<?php

declare(strict_types=1);

namespace App\Spam;

use App\Config\Config;
use App\Config\Settings;
use App\Support\Logger;

/**
 * DNSBL/URIBL queries.
 *
 * dns_get_record() is used instead of checkdnsrr() because only that way the
 * response codes can be told apart: 127.255.255.x means "access denied" and is
 * NOT a match but a query error.
 */
final class DnsblChecker
{
    private const IP_ZONES = [
        'bl.spamcop.net',
        'b.barracudacentral.org',
    ];

    private const DOMAIN_ZONES = [
        'dbl.spamhaus.org',
    ];

    private int $queries = 0;

    private bool $noAnswer = false;

    /** @var array<string,bool> */
    private array $cache = [];

    /** @var \Closure(string):(array<int,array<string,mixed>>|false) */
    private readonly \Closure $resolver;

    public function __construct(?\Closure $resolver = null)
    {
        $this->resolver = $resolver ?? static fn (string $host): array|false => @dns_get_record($host, DNS_A);
    }

    /** Resets the query limit (once per message). */
    public function reset(): void
    {
        $this->queries = 0;
    }

    /**
     * @return array{listed:bool,zones:array<int,string>,error:bool}
     */
    public function checkIp(string $ip): array
    {
        return $this->query($ip, self::IP_ZONES, true);
    }

    /**
     * @return array{listed:bool,zones:array<int,string>,error:bool}
     */
    public function checkDomain(string $domain): array
    {
        return $this->query($domain, self::DOMAIN_ZONES, false);
    }

    /**
     * @param array<int,string> $zones
     * @return array{listed:bool,zones:array<int,string>,error:bool}
     */
    private function query(string $value, array $zones, bool $reverse): array
    {
        $result = ['listed' => false, 'zones' => [], 'error' => false];

        if ($value === '' || !Settings::getBool('use_dnsbl', true)) {
            return $result;
        }

        $maxQueries = Settings::getInt('dnsbl.max_queries_per_mail', 4);
        foreach ($zones as $zone) {
            $key = $zone . '|' . $value;
            if (!isset($this->cache[$key])) {
                if ($this->queries >= $maxQueries) {
                    Logger::warning('log.dnsbl_limit', ['queries' => $this->queries, 'max' => $maxQueries]);
                    $result['error'] = true;
                    break;
                }
                $host = ($reverse ? $this->reverseIp($value) : $value) . '.' . $zone;
                $this->queries++;
                Logger::debug('log.dnsbl_query', ['zone' => $zone, 'value' => $value]);

                $listed = $this->lookup($host);
                if ($listed === null) {
                    // Rejected query: no match and do not cache.
                    Logger::warning('log.dnsbl_refused', ['zone' => $zone]);
                    $result['error'] = true;
                    continue;
                }
                $this->cache[$key] = $listed;
                Logger::debug('log.dnsbl_result', ['zone' => $zone, 'value' => $value, 'result' => match (true) {
                    $this->noAnswer => \App\Support\Lang::t('x.check_no_answer', 'no answer'),
                    $listed         => \App\Support\Lang::t('x.check_hit', 'hit'),
                    default         => \App\Support\Lang::t('x.check_clean', 'no hit'),
                }]);
                if ($listed) {
                    Logger::info('log.dnsbl_hit', ['zone' => $zone, 'value' => $value]);
                }
            }

            if ($this->cache[$key]) {
                $result['listed'] = true;
                $result['zones'][] = $zone;
            }
        }

        return $result;
    }

    /**
     * Matches are answers from 127.0.0.0/8; 127.255.255.x however reports a rejected
     * query (null).
     */
    private function lookup(string $host): ?bool
    {
        $records = ($this->resolver)($host);
        $this->noAnswer = $records === false;
        foreach ($records ?: [] as $record) {
            $ip = (string) ($record['ip'] ?? '');
            if (str_starts_with($ip, '127.255.255.')) {
                return null;
            }
            if (str_starts_with($ip, '127.')) {
                return true;
            }
        }

        return false;
    }

    private function reverseIp(string $ip): string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            return '';
        }
        $parts = array_reverse(explode('.', $ip));

        return implode('.', $parts);
    }

    /** IPv6 addresses are not checked (the lists are IPv4-based). */
    public static function isIpv4(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
    }
}
