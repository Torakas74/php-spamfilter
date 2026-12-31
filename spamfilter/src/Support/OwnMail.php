<?php

declare(strict_types=1);

namespace App\Support;

use App\Config\Config;
use App\Config\Settings;

/**
 * Signed marker of the program's mails (daily report, emergency access …).
 *
 * The filter does not rate its own mails. Anyone can imitate subject and header
 * name, so only a signature with the key of this installation counts. It is tied
 * to the Message-ID and the point in time.
 */
final class OwnMail
{
    public const DEFAULT_HEADER = 'X-Spamfilter-Report';

    /** A marker is valid this long; also covers longer cron outages. */
    private const MAX_AGE = 30 * 86400;

    public static function headerName(): string
    {
        $name = trim(Settings::getString('report.skip_header', self::DEFAULT_HEADER));

        return preg_match('/^[A-Za-z0-9-]+$/', $name) === 1 ? $name : self::DEFAULT_HEADER;
    }

    public static function newMessageId(string $from): string
    {
        $domain = substr((string) strrchr($from, '@'), 1);
        if (preg_match('/^[A-Za-z0-9.-]+$/', $domain) !== 1) {
            $domain = 'spamfilter.invalid';
        }

        return '<' . bin2hex(random_bytes(16)) . '@' . $domain . '>';
    }

    public static function sign(string $messageId, ?int $time = null): string
    {
        $time ??= time();

        return 'v1.' . $time . '.' . self::mac($time, $messageId);
    }

    /** @param array<string,mixed> $headers headers with lower-cased names */
    public static function verify(array $headers): bool
    {
        $messageId = trim((string) (((array) ($headers['message-id'] ?? []))[0] ?? ''));
        if ($messageId === '') {
            return false;
        }
        foreach ((array) ($headers[strtolower(self::headerName())] ?? []) as $value) {
            if (preg_match('/^v1\.(\d{1,12})\.([0-9a-f]{64})$/', trim((string) $value), $m) !== 1) {
                continue;
            }
            $age = time() - (int) $m[1];
            if ($age <= self::MAX_AGE && $age >= -86400 && hash_equals(self::mac((int) $m[1], $messageId), $m[2])) {
                return true;
            }
        }

        return false;
    }

    private static function mac(int $time, string $messageId): string
    {
        // Own subkey, so that the signature reveals nothing about the encryption.
        $key = hash_hmac('sha256', 'own-mail-v1', Config::encryptionKey(), true);

        return hash_hmac('sha256', $time . '|' . $messageId, $key);
    }
}
