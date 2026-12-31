<?php

declare(strict_types=1);

namespace App\Spam\SA;

use App\Support\Logger;

/**
 * DNS blocklists for the SpamAssassin rules (modelled on Plugin::DNSEval and
 * Plugin::URIDNSBL, only the query types check_rbl and urirhsbl/urirhssub).
 *
 * PHP queries one after another and cannot set a time limit per query, therefore
 * number and total duration are limited per message.
 */
final class DnsLists
{
    /** Lists that require a contract or registration. */
    private const SKIPPED = '/(?:mail-abuse\.com|support-intelligence\.net|bondedsender\.org|habeas\.com|senderscore\.com|isipp\.com)\.?$/i';

    /** @var array<string,array<int,string>> */
    private array $cache = [];

    private int $queries = 0;

    private float $spent = 0.0;

    private bool $limitLogged = false;

    /** @var \Closure(string,string):(array<int,string>|null) */
    private readonly \Closure $resolver;

    /**
     * @param (\Closure(string,string):(array<int,string>|null))|null $resolver answers per name and type, null on error
     */
    public function __construct(
        ?\Closure $resolver = null,
        private readonly int $maxQueries = 30,
        private readonly float $maxSeconds = 10.0,
    ) {
        $this->resolver = $resolver ?? self::systemResolver(...);
    }

    /** The limits apply per message. */
    /** @return array{queries:int,seconds:float} since the last reset() */
    public function stats(): array
    {
        return ['queries' => $this->queries, 'seconds' => round($this->spent, 2)];
    }

    public function reset(): void
    {
        $this->queries = 0;
        $this->spent = 0.0;
        $this->limitLogged = false;
    }

    /** @return array<int,string> answers; empty if not listed or not queryable */
    public function query(string $name, string $type = 'A'): array
    {
        $name = strtolower(rtrim($name, '.'));
        if (preg_match(self::SKIPPED, $name) === 1) {
            return [];
        }
        $key = $type . ' ' . $name;
        if (isset($this->cache[$key])) {
            return $this->cache[$key];
        }
        if ($this->queries >= $this->maxQueries || $this->spent >= $this->maxSeconds) {
            if (!$this->limitLogged) {
                Logger::warning('log.sa_dns_limit', ['queries' => $this->queries, 'seconds' => round($this->spent, 1)]);
                $this->limitLogged = true;
            }

            return [];
        }

        $this->queries++;
        $start = microtime(true);
        $answer = ($this->resolver)($name, $type);
        $this->spent += microtime(true) - $start;
        if ($answer === null) {
            return [];
        }

        return $this->cache[$key] = $answer;
    }

    /**
     * Does an answer match the rule's subtest? 127.255.255.x reports a rejected query
     * and is only a match if the rule asks for exactly that.
     */
    public static function matches(string $answer, string $subtest, string $type = 'A'): bool
    {
        $refused = str_starts_with($answer, '127.255.255.');
        if (preg_match('/^\d+\.\d+\.\d+\.\d+$/', $subtest) === 1) {
            return $answer === $subtest;
        }
        if ($subtest === '' || ctype_digit($subtest)) {
            if ($type !== 'A') {
                return $answer !== '';
            }
            if ($refused || !str_starts_with($answer, '127.')) {
                return false;
            }

            return $subtest === '' || (ip2long($answer) & (int) $subtest) !== 0;
        }

        return @preg_match('/' . str_replace('/', '\\/', $subtest) . '/', $answer) === 1;
    }

    /** @return array<int,string>|null */
    private static function systemResolver(string $name, string $type): ?array
    {
        $records = @dns_get_record($name, match ($type) {
            'TXT' => DNS_TXT,
            'MX' => DNS_MX,
            default => DNS_A,
        });
        if ($records === false) {
            return null;
        }

        return array_map(
            static fn(array $r): string => (string) ($r['ip'] ?? $r['txt'] ?? $r['target'] ?? ''),
            $records
        );
    }
}
