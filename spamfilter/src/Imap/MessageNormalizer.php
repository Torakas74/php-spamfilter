<?php

declare(strict_types=1);

namespace App\Imap;

/**
 * Normalisation of a mail.
 *
 * Goal: ONE text from which Bayes and keywords learn, PLUS the structured
 * details the heuristics evaluate. It is important that training and rating
 * take the same path – therefore both use the same normaliser.
 */
final class MessageNormalizer
{
    public const MAX_TEXT_LENGTH = 4000;

    /**
     * @param array<string,mixed> $header
     * @param array<string,mixed> $body
     */
    public static function normalize(array $header, array $body): NormalizedMessage
    {
        $html = (string) ($body['html'] ?? '');
        $plain = (string) ($body['plain'] ?? '');

        $text = trim($plain) !== '' ? $plain : self::htmlToText($html);
        $text = self::stripQuotes($text);
        $text = self::collapse($text);

        $links = self::extractLinks($plain, $html);
        $domains = [];
        foreach ($links as $link) {
            $host = parse_url($link, PHP_URL_HOST);
            if (is_string($host) && $host !== '') {
                $domains[] = strtolower($host);
            }
        }
        $domains = array_values(array_unique($domains));

        return new NormalizedMessage(
            (int) ($header['uid'] ?? 0),
            (string) ($header['subject'] ?? ''),
            $text,
            (string) ($header['from'] ?? ''),
            (string) ($header['from_addr'] ?? ''),
            (string) ($header['from_domain'] ?? ''),
            (string) ($header['return_path_domain'] ?? ''),
            (string) ($header['reply_to_domain'] ?? ''),
            (string) ($header['date'] ?? ''),
            isset($header['sent_at']) && is_int($header['sent_at']) ? $header['sent_at'] : null,
            (string) ($header['received_spf'] ?? ''),
            (string) ($header['auth_results'] ?? ''),
            (string) ($header['x_mailer'] ?? ''),
            (bool) ($body['has_text'] ?? false),
            (bool) ($body['has_html'] ?? false),
            (string) ($body['charset'] ?? 'UTF-8'),
            self::extractPreheader($html),
            $links,
            $domains,
            (int) ($body['attachment_count'] ?? 0),
            (bool) ($body['encrypted'] ?? false),
            (int) ($body['size'] ?? 0),
            (array) ($header['headers'] ?? []),
            $html, // rawHtml
            $plain, // rawBody
            (array) ($body['mime_meta'] ?? []), // mimeMeta
            (string) ($body['raw'] ?? ''),
        );
    }

    /** HTML → plain text (without an external library). */
    public static function htmlToText(string $html): string
    {
        if (trim($html) === '') {
            return '';
        }

        $text = preg_replace('#<(script|style|head|title)[^>]*>.*?</\1>#is', ' ', $html) ?? $html;
        $text = preg_replace('#<br\s*/?>#i', "\n", $text) ?? $text;
        $text = preg_replace('#</(p|div|tr|li|h[1-6])>#i', "\n", $text) ?? $text;
        $text = preg_replace('#<[^>]+>#', ' ', $text) ?? $text;
        $text = html_entity_decode($text, ENT_QUOTES | ENT_HTML5, 'UTF-8');

        return trim($text);
    }

    /** Removes quotes, disclaimers and signatures. */
    public static function stripQuotes(string $text): string
    {
        if ($text === '') {
            return '';
        }

        $lines = preg_split("/\r\n|\n|\r/", $text) ?: [];
        $kept = [];
        $inQuote = false;

        foreach ($lines as $line) {
            $trimmed = trim($line);

            if (preg_match('/^-{2,}\s*Original Message\s*-{2,}/i', $trimmed) === 1
                || preg_match('/^-{2,}\s*Weitergeleitete Nachricht\s*-{2,}/i', $trimmed) === 1
                || preg_match('/^Am\s+.+\s+schrieb\s+.+:$/i', $trimmed) === 1
                || preg_match('/^From:\s+.+$/i', $trimmed) === 1 && $inQuote) {
                $inQuote = true;
                continue;
            }
            if (str_starts_with($trimmed, '>')) {
                continue;
            }
            if ($inQuote) {
                continue;
            }
            if (preg_match('/^(Diese Nachricht|Diese E-Mail|This message|The information contained|Vielen Dank für Ihre Nachricht)/i', $trimmed) === 1) {
                break;
            }
            if ($trimmed === '--' || $trimmed === '-- ') {
                break;
            }

            $kept[] = $line;
        }

        return trim(implode("\n", $kept));
    }

    /** Removes tracking parameters and normalises a link. */
    public static function normalizeUrl(string $url): string
    {
        $url = trim($url);
        if ($url === '') {
            return '';
        }

        $parts = parse_url($url);
        if ($parts === false || !isset($parts['host'])) {
            return '';
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? 'http'));
        $host = strtolower((string) $parts['host']);
        $host = preg_replace('/^www\./', '', $host) ?? $host;
        $path = (string) ($parts['path'] ?? '');
        $path = rtrim($path, '/');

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

    /**
     * @return array<int,string> normalised links
     */
    public static function extractLinks(string $plain, string $html): array
    {
        $links = [];

        if ($html !== '') {
            if (preg_match_all('/href\s*=\s*["\']([^"\']+)["\']/i', $html, $m) > 0) {
                foreach ($m[1] as $href) {
                    if (preg_match('#^(https?://|mailto:)#i', $href) === 1) {
                        $links[] = $href;
                    }
                }
            }
        }

        if (preg_match_all('#\bhttps?://[^\s<>"\')]+#i', $plain, $m) > 0) {
            foreach ($m[0] as $url) {
                $links[] = rtrim($url, '.,;:');
            }
        }

        $normalized = [];
        foreach ($links as $link) {
            $url = self::normalizeUrl($link);
            if ($url !== '') {
                $normalized[$url] = $url;
            }
        }

        return array_values($normalized);
    }

    /** Determines the hidden preview text (preheader) of an HTML mail. */
    public static function extractPreheader(string $html): ?string
    {
        if ($html === '') {
            return null;
        }

        if (preg_match('/<div[^>]*class\s*=\s*["\'][^"\']*preheader[^"\']*["\'][^>]*>(.*?)<\/div>/is', $html, $m) === 1) {
            $value = trim(html_entity_decode(strip_tags($m[1]), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
            if ($value !== '') {
                return $value;
            }
        }

        return null;
    }

    public static function collapse(string $text): string
    {
        $text = str_replace("\xC2\xA0", ' ', $text);
        $text = preg_replace('/[ \t]+/', ' ', $text) ?? $text;
        $text = preg_replace('/\n{3,}/', "\n\n", $text) ?? $text;
        $text = trim($text);

        if (strlen($text) > self::MAX_TEXT_LENGTH) {
            $text = substr($text, 0, self::MAX_TEXT_LENGTH);
        }

        return $text;
    }
}
