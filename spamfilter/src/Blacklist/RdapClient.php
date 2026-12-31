<?php

declare(strict_types=1);

namespace App\Blacklist;

use App\Config\Config;
use App\Config\Settings;
use App\Support\Logger;

/**
 * RDAP query: registration date of a domain.
 *
 * RDAP is an open protocol without a key. The bootstrap (TLD → RDAP server)
 * is cached locally, and so are the results (7 days), so that a registry is not
 * queried for every mail.
 *
 * Privacy: the sender domain is queried at the registry here – the same
 * category as a DNSBL query. Therefore OFF by default.
 */
final class RdapClient
{
    private const BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
    private const CACHE_TTL = 604800; // 7 days

    public static function enabled(): bool
    {
        return Settings::getBool('use_rdap', false);
    }

    /**
     * Age of the domain in days (null if unknown).
     */
    public static function ageInDays(string $domain): ?int
    {
        $domain = strtolower(trim($domain, '.'));
        if ($domain === '' || !str_contains($domain, '.')) {
            return null;
        }

        $cache = self::cache();
        $key = hash('sha256', $domain);
        if (isset($cache[$key])) {
            $entry = $cache[$key];
            if (($entry['at'] ?? 0) + self::CACHE_TTL < time()) {
                return null;
            }

            Logger::debug('log.rdap_hit', ['domain' => $domain]);

            return isset($entry['days']) ? (int) $entry['days'] : null;
        }

        Logger::debug('log.rdap_miss', ['domain' => $domain]);
        $registered = self::fetchRegistrationDate($domain);
        if ($registered === null) {
            return null;
        }

        $days = (int) floor((time() - $registered->getTimestamp()) / 86400);
        $cache[$key] = ['at' => time(), 'days' => $days];
        self::writeCache($cache);

        return $days;
    }

    private static function fetchRegistrationDate(string $domain): ?\DateTimeImmutable
    {
        $base = self::baseUrl($domain);
        if ($base === null) {
            return null;
        }

        $context = stream_context_create([
            'http' => ['timeout' => 8, 'user_agent' => 'Spamfilter/1.0', 'follow_location' => 1],
            'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
        ]);

        $body = @file_get_contents($base . '/domain/' . rawurlencode($domain), false, $context, 0, 512 * 1024);
        if ($body === false) {
            Logger::warning('log.rdap_failed', ['domain' => $domain, 'base' => $base]);
            return null;
        }

        Logger::debug('log.rdap_received', ['domain' => $domain, 'bytes' => strlen($body)]);
        $data = json_decode($body, true);
        if (!is_array($data)) {
            Logger::error('log.rdap_json', ['domain' => $domain]);
            return null;
        }

        foreach ((array) ($data['events'] ?? []) as $event) {
            if (!is_array($event)) {
                continue;
            }
            if (strtolower((string) ($event['eventAction'] ?? '')) === 'registration') {
                $date = (string) ($event['eventDate'] ?? '');
                if ($date !== '') {
                    try {
                        return new \DateTimeImmutable($date);
                    } catch (\Throwable) {
                        return null;
                    }
                }
            }
        }

        return null;
    }

    private static function baseUrl(string $domain): ?string
    {
        $parts = explode('.', $domain);
        $tld = strtolower((string) end($parts));
        $bootstrap = self::bootstrap();

        foreach ($bootstrap as $entry) {
            if (!is_array($entry) || count($entry) < 2) {
                continue;
            }
            $tlds = (array) ($entry[0] ?? []);
            $url = (string) ($entry[1] ?? '');
            foreach ($tlds as $candidate) {
                if (strtolower((string) $candidate) === $tld) {
                    return rtrim($url, '/');
                }
            }
        }

        return null;
    }

    /** @return array<int,array<int,string>> */
    private static function bootstrap(): array
    {
        $file = Config::storage('lists/rdap-bootstrap.json');
        if (is_file($file) && (time() - (int) filemtime($file)) < 30 * 86400) {
            $data = json_decode((string) @file_get_contents($file), true);
            if (is_array($data)) {
                return $data;
            }
        }

        $context = stream_context_create([
            'http' => ['timeout' => 15, 'user_agent' => 'Spamfilter/1.0'],
            'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
        ]);
        $body = @file_get_contents(self::BOOTSTRAP_URL, false, $context, 0, 2 * 1024 * 1024);
        if ($body === false) {
            Logger::error('log.rdap_bootstrap');
            return [];
        }

        $data = json_decode($body, true);
        $services = is_array($data) && isset($data['services']) && is_array($data['services']) ? $data['services'] : [];

        $dir = Config::storage('lists');
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        @file_put_contents($dir . '/rdap-bootstrap.json', (string) json_encode($services), LOCK_EX);

        return $services;
    }

    /** @return array<string,array<string,mixed>> */
    private static function cache(): array
    {
        $file = Config::storage('lists/rdap-cache.json');
        if (!is_file($file)) {
            return [];
        }
        $data = json_decode((string) @file_get_contents($file), true);

        return is_array($data) ? $data : [];
    }

    /** @param array<string,array<string,mixed>> $cache */
    private static function writeCache(array $cache): void
    {
        $dir = Config::storage('lists');
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        @file_put_contents($dir . '/rdap-cache.json', (string) json_encode($cache), LOCK_EX);
    }
}
