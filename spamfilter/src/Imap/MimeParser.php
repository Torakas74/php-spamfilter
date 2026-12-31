<?php

declare(strict_types=1);

namespace App\Imap;

/**
 * Small MIME parser for the PureDriver: returns the text and HTML part of a
 * message (decoded, UTF-8) and counts the attachments.
 */
final class MimeParser
{
    private const MAX_DEPTH = 10;

    /** @return array{plain:string,html:string,charset:string,attachments:int,encrypted:bool} */
    public static function parse(string $raw): array
    {
        $result = ['plain' => '', 'html' => '', 'charset' => 'UTF-8', 'attachments' => 0, 'encrypted' => false];
        self::walk($raw, $result, 0);

        return $result;
    }

    /** @param array{plain:string,html:string,charset:string,attachments:int,encrypted:bool} $result */
    private static function walk(string $part, array &$result, int $depth): void
    {
        [$head, $body] = array_pad(preg_split('/\r?\n\r?\n/', $part, 2) ?: [], 2, '');
        // A part without any headers starts with the empty line.
        if (preg_match('/^\r?\n/', $part) === 1) {
            [$head, $body] = ['', ltrim($part, "\r\n")];
        }
        $headers = HeaderParser::split($head);
        $first = static function (string $name) use ($headers): string {
            $value = $headers[$name] ?? '';

            return (string) (is_array($value) ? reset($value) : $value);
        };

        $contentType = $first('content-type') !== '' ? $first('content-type') : 'text/plain';
        $type = strtolower(trim(explode(';', $contentType)[0]));

        if (str_starts_with($type, 'multipart/')) {
            if ($type === 'multipart/encrypted') {
                $result['encrypted'] = true;
            }
            $boundary = self::parameter($contentType, 'boundary');
            if ($boundary === '' || $depth >= self::MAX_DEPTH) {
                return;
            }
            $delimiter = '/(?:^|\r?\n)--' . preg_quote($boundary, '/') . '(--)?[ \t]*(?=\r?\n|$)/';
            $segments = preg_split($delimiter, $body, -1, PREG_SPLIT_DELIM_CAPTURE) ?: [];
            // Index 0 is the preamble; after the end delimiter only the epilogue follows.
            for ($i = 1, $count = count($segments); $i < $count; $i++) {
                if ($segments[$i] === '--') {
                    break;
                }
                self::walk(preg_replace('/^\r?\n/', '', $segments[$i]) ?? '', $result, $depth + 1);
            }

            return;
        }

        if ($type === 'application/pkcs7-mime') {
            $result['encrypted'] = true;
        }

        $disposition = strtolower($first('content-disposition'));
        $isText = $type === 'text/plain' || $type === 'text/html';
        if (str_starts_with($disposition, 'attachment') || !$isText) {
            $result['attachments']++;

            return;
        }

        $key = $type === 'text/html' ? 'html' : 'plain';
        if ($result[$key] !== '') {
            return;
        }

        $encoding = strtolower(trim($first('content-transfer-encoding')));
        if ($encoding === 'base64') {
            // Truncated data (partial fetch) should remain readable too.
            $body = (string) base64_decode($body, false);
        } elseif ($encoding === 'quoted-printable') {
            $body = quoted_printable_decode($body);
        }

        $charset = self::parameter($contentType, 'charset');
        if ($charset !== '') {
            $result['charset'] = $charset;
        }
        $result[$key] = self::toUtf8($body, $charset);
    }

    private static function parameter(string $header, string $name): string
    {
        return preg_match('/;\s*' . $name . '\s*=\s*(?:"([^"]*)"|([^;\s]+))/i', $header, $m) === 1
            ? ($m[1] !== '' ? $m[1] : ($m[2] ?? ''))
            : '';
    }

    public static function toUtf8(string $text, string $charset): string
    {
        $charset = strtoupper($charset);
        if ($charset !== '' && $charset !== 'UTF-8' && $charset !== 'US-ASCII') {
            try {
                return mb_convert_encoding($text, 'UTF-8', $charset);
            } catch (\ValueError) {
                // unknown character set: clean up below
            }
        }

        return mb_check_encoding($text, 'UTF-8') ? $text : mb_convert_encoding($text, 'UTF-8', 'Windows-1252');
    }
}
