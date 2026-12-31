<?php

declare(strict_types=1);

namespace App\Blacklist;

/**
 * Normalisation of URLs for comparison with phishing lists.
 *
 * Important: the full path is compared on purpose. Comparing the domain only
 * would be too coarse (shared hosting services such as vercel.app host
 * thousands of perfectly legitimate pages).
 */
final class UrlMatcher
{
    public static function normalize(string $url): string
    {
        $url = trim($url);
        if ($url === '') {
            return '';
        }
        if (!preg_match('#^https?://#i', $url)) {
            return '';
        }

        $parts = parse_url($url);
        if ($parts === false || !isset($parts['host'])) {
            return '';
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? 'http'));
        $host = strtolower((string) $parts['host']);
        $host = preg_replace('/^www\./', '', $host) ?? $host;
        $path = rtrim((string) ($parts['path'] ?? ''), '/');

        $query = '';
        if (isset($parts['query']) && $parts['query'] !== '') {
            parse_str((string) $parts['query'], $params);
            foreach (array_keys($params) as $key) {
                $lower = strtolower((string) $key);
                if (str_starts_with($lower, 'utm_') || in_array($lower, ['fbclid', 'gclid', 'mc_cid', 'mc_eid', 'ref', 'ref_src'], true)) {
                    unset($params[$key]);
                }
            }
            if ($params !== []) {
                ksort($params);
                $query = http_build_query($params);
            }
        }

        return $scheme . '://' . $host . $path . ($query !== '' ? '?' . $query : '');
    }

    public static function host(string $url): string
    {
        $host = parse_url($url, PHP_URL_HOST);

        return is_string($host) ? strtolower(preg_replace('/^www\./', '', $host) ?? $host) : '';
    }
}
