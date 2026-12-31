<?php

declare(strict_types=1);

namespace App\Imap;

/**
 * Parses raw RFC 822 headers reliably.
 *
 * A deliberate own implementation instead of imap_rfc822_parse_headers(),
 * because we need all headers reliably (Authentication-Results, Received-SPF …)
 * and want to keep the raw data for the heuristics.
 */
final class HeaderParser
{
    /**
     * @return array<string,mixed>
     */
    public static function parse(string $raw, int $uid = 0): array
    {
        $headers = self::split($raw);

        $from = self::stringValue($headers['from'] ?? '');
        $replyTo = self::stringValue($headers['reply-to'] ?? '');
        $returnPath = self::stringValue($headers['return-path'] ?? '');

        $fromAddr = self::extractAddress($from);
        $replyAddr = self::extractAddress($replyTo);
        $returnAddr = self::extractAddress($returnPath);

        $date = self::stringValue($headers['date'] ?? '');
        $sentAt = null;
        if ($date !== '') {
            $timestamp = strtotime($date);
            if ($timestamp !== false) {
                $sentAt = $timestamp;
            }
        }

        return [
            'uid'                => $uid,
            'subject'            => self::decodeValue(self::stringValue($headers['subject'] ?? '')),
            'from'               => self::decodeValue($from),
            'from_addr'          => $fromAddr,
            'from_domain'        => self::domainOf($fromAddr),
            'reply_to'           => self::decodeValue($replyTo),
            'reply_to_addr'      => $replyAddr,
            'reply_to_domain'    => self::domainOf($replyAddr),
            'return_path'        => self::decodeValue($returnPath),
            'return_path_addr'   => $returnAddr,
            'return_path_domain' => self::domainOf($returnAddr),
            'to'                 => self::decodeValue(self::stringValue($headers['to'] ?? '')),
            'cc'                 => self::decodeValue(self::stringValue($headers['cc'] ?? '')),
            'date'               => $date,
            'sent_at'            => $sentAt,
            'message_id'         => trim(self::stringValue($headers['message-id'] ?? '')),
            'received_spf'       => trim(self::stringValue($headers['received-spf'] ?? '')),
            'auth_results'       => trim(self::stringValue($headers['authentication-results'] ?? '')),
            'x_mailer'           => trim(self::stringValue($headers['x-mailer'] ?? '')),
            'list_id'            => trim(self::stringValue($headers['list-id'] ?? '')),
            'return_path_present'=> array_key_exists('return-path', $headers),
            'headers'            => $headers,
            'raw'                => $raw,
        ];
    }

    private static function stringValue(mixed $value): string
    {
        if (is_array($value)) {
            return (string) ($value[0] ?? '');
        }
        return (string) $value;
    }

    /**
     * Splits a header block into name => value (folding resolved).
     *
     * Headers occurring several times (especially Received) are collected as a list
     * in their original order, all others remain strings. That way hop information
     * for determining the IP is not lost.
     *
     * @return array<string,string|array<int,string>>
     */
    public static function split(string $raw): array
    {
        $headers = [];
        $currentName = '';
        $currentValue = '';

        $flush = static function () use (&$headers, &$currentName, &$currentValue): void {
            if ($currentName === '') {
                return;
            }
            $value = trim($currentValue);
            if (isset($headers[$currentName])) {
                if (!is_array($headers[$currentName])) {
                    $headers[$currentName] = [$headers[$currentName]];
                }
                $headers[$currentName][] = $value;
            } else {
                $headers[$currentName] = $value;
            }
            $currentName = '';
            $currentValue = '';
        };

        $lines = preg_split("/\r\n|\n|\r/", $raw) ?: [];
        foreach ($lines as $line) {
            if ($line === '') {
                continue;
            }
            if (preg_match('/^\s+/', $line) === 1) {
                // Continuation line
                if ($currentName !== '') {
                    $currentValue .= ' ' . trim($line);
                }
                continue;
            }
            if (strpos($line, ':') === false) {
                continue;
            }

            $flush();

            [$name, $value] = explode(':', $line, 2);
            $currentName = strtolower(trim($name));
            $currentValue = trim($value);
        }

        $flush();

        return $headers;
    }

    /** Extracts the bare address from a From/Reply-To field. */
    public static function extractAddress(string $value): string
    {
        if ($value === '') {
            return '';
        }
        if (preg_match('/<([^>]+)>/', $value, $m) === 1) {
            return strtolower(trim($m[1]));
        }
        $value = trim($value);
        if (str_contains($value, '@')) {
            return strtolower(trim(explode(' ', $value)[0]));
        }

        return '';
    }

    public static function domainOf(string $address): string
    {
        $address = strtolower(trim($address));
        if (!str_contains($address, '@')) {
            return '';
        }
        $parts = explode('@', $address);

        return trim((string) end($parts));
    }

    /** Converts RFC 2047 encoded values to UTF-8. */
    public static function decodeValue(string $value): string
    {
        if ($value === '' || !str_contains($value, '=?')) {
            return $value;
        }
        $decoded = @iconv_mime_decode($value, ICONV_MIME_DECODE_CONTINUE_ON_ERROR, 'UTF-8');

        return is_string($decoded) && $decoded !== '' ? $decoded : $value;
    }
}
