<?php

declare(strict_types=1);

namespace App\Spam;

/**
 * Marks a message with a prefix in the subject.
 *
 * IMAP cannot change headers – so the message is appended again with a changed
 * subject (APPEND) and the original is deleted. Message-ID, receipt date and read
 * status are preserved.
 */
final class SubjectMarker
{
    public const MARKER_HEADER = 'X-Spamfilter-Marked';
    public const SCORE_HEADER = 'X-Spamfilter-Score';

    /** Maximum size up to which a message is rewritten. */
    public const MAX_REWRITE_BYTES = 2097152; // 2 MB

    /**
     * Checks whether the raw data is already marked.
     */
    public static function isMarked(string $raw, string $prefix = ''): bool
    {
        if (stripos($raw, self::MARKER_HEADER) !== false) {
            return true;
        }

        if ($prefix !== '' && preg_match('/^Subject:\s*' . preg_quote($prefix, '/') . '/mi', $raw) === 1) {
            return true;
        }

        return false;
    }

    /**
     * Puts the prefix in front of the subject and adds the marker headers.
     */
    public static function mark(string $raw, string $prefix, float $score = 0.0): string
    {
        if ($prefix === '') {
            return $raw;
        }

        [$headers, $body] = self::split($raw);

        $headers = self::setSubject($headers, $prefix, true);
        $headers = self::removeHeader($headers, self::MARKER_HEADER);
        $headers = self::removeHeader($headers, self::SCORE_HEADER);

        $headers .= "\r\n" . self::MARKER_HEADER . ': ' . date('r') . "\r\n";
        $headers .= self::SCORE_HEADER . ': ' . number_format($score, 4);

        return $headers . "\r\n\r\n" . $body;
    }

    /**
     * Removes the prefix and the marker headers again.
     */
    public static function unmark(string $raw, string $prefix): string
    {
        [$headers, $body] = self::split($raw);

        $headers = self::setSubject($headers, $prefix, false);
        $headers = self::removeHeader($headers, self::MARKER_HEADER);
        $headers = self::removeHeader($headers, self::SCORE_HEADER);

        return $headers . "\r\n\r\n" . $body;
    }

    /**
     * @return array{0:string,1:string} header block and body
     */
    private static function split(string $raw): array
    {
        $separator = strpos($raw, "\r\n\r\n");
        $length = 4;
        if ($separator === false) {
            $separator = strpos($raw, "\n\n");
            $length = 2;
        }
        if ($separator === false) {
            return [rtrim($raw, "\r\n"), ''];
        }

        return [
            rtrim(substr($raw, 0, $separator), "\r\n"),
            substr($raw, $separator + $length),
        ];
    }

    /**
     * Sets or removes the prefix in the Subject line.
     */
    private static function setSubject(string $headers, string $prefix, bool $add): string
    {
        $lines = preg_split("/\r\n|\n/", $headers) ?: [];
        $result = [];
        $subjectSeen = false;

        foreach ($lines as $line) {
            if (preg_match('/^Subject\s*:(.*)$/i', $line, $m) === 1) {
                $value = ltrim($m[1]);
                if ($add) {
                    if (!str_starts_with($value, $prefix)) {
                        $value = $prefix . $value;
                    }
                } elseif (str_starts_with($value, $prefix)) {
                    $value = substr($value, strlen($prefix));
                }
                $result[] = 'Subject: ' . $value;
                $subjectSeen = true;
                continue;
            }
            $result[] = $line;
        }

        if (!$subjectSeen) {
            $result[] = 'Subject: ' . ($add ? $prefix : '');
        }

        return implode("\r\n", $result);
    }

    private static function removeHeader(string $headers, string $name): string
    {
        $lines = preg_split("/\r\n|\n/", $headers) ?: [];
        $result = [];

        foreach ($lines as $line) {
            if (preg_match('/^' . preg_quote($name, '/') . '\s*:/i', $line) === 1) {
                continue;
            }
            $result[] = $line;
        }

        return implode("\r\n", $result);
    }
}
