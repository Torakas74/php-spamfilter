<?php

declare(strict_types=1);

namespace App\Spam;

use App\Config\Database;
use App\Support\Logger;

/**
 * Release links: allow releasing a single mail again without signing in (and
 * learning it as ham).
 *
 * The token is tied to exactly one message, can be used once and expires. It
 * grants NO session.
 */
final class ReleaseToken
{
    public const TTL_DAYS = 7;

    public static function create(int $mailboxId, int $uid, string $ip = '', ?int $logId = null): string
    {
        $token = bin2hex(random_bytes(32));

        Database::execute(
            'INSERT INTO `release_tokens` (`mailbox_id`, `uid`, `log_id`, `token_hash`, `expires_at`, `ip`) VALUES (?, ?, ?, ?, ?, ?)',
            [
                $mailboxId,
                $uid,
                $logId,
                hash('sha256', $token),
                date('Y-m-d H:i:s', time() + self::TTL_DAYS * 86400),
                substr($ip, 0, 45),
            ]
        );

        return $token;
    }

    /**
     * @return array<string,mixed>|null
     */
    public static function find(string $token): ?array
    {
        if (!self::isToken($token)) {
            return null;
        }

        return Database::fetchOne(
            'SELECT `id`, `mailbox_id`, `uid`, `log_id`, `expires_at`, `used_at` FROM `release_tokens` WHERE `token_hash` = ?',
            [hash('sha256', $token)]
        );
    }

    /**
     * @return array<string,mixed>|null data for a valid, unused token
     */
    public static function consume(string $token): ?array
    {
        $row = self::find($token);
        if ($row === null) {
            Logger::warning('log.token_invalid');
            return null;
        }
        if ($row['used_at'] !== null) {
            Logger::warning('log.token_used', ['id' => $row['id']]);
            return null;
        }
        if (strtotime((string) $row['expires_at']) < time()) {
            Logger::warning('log.token_expired', ['id' => $row['id']]);
            return null;
        }

        Database::execute('UPDATE `release_tokens` SET `used_at` = NOW() WHERE `id` = ?', [(int) $row['id']]);
        Logger::info('log.token_redeemed', ['id' => $row['id'], 'mailbox' => $row['mailbox_id'], 'uid' => $row['uid']]);

        return $row;
    }

    public static function isToken(string $token): bool
    {
        return preg_match('/^[a-f0-9]{64}$/', $token) === 1;
    }

    /** @return array<int,array<string,mixed>> */
    public static function forMailbox(int $mailboxId, int $limit = 100): array
    {
        return Database::fetchAll(
            'SELECT `id`, `uid`, `expires_at`, `used_at`, `created_at` FROM `release_tokens` '
            . 'WHERE `mailbox_id` = ? ORDER BY `id` DESC LIMIT ' . max(1, min(500, $limit)),
            [$mailboxId]
        );
    }

    public static function cleanup(): int
    {
        return Database::execute('DELETE FROM `release_tokens` WHERE `expires_at` < ?', [date('Y-m-d H:i:s', time() - 86400)]);
    }
}
