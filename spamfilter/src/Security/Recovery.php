<?php

declare(strict_types=1);

namespace App\Security;

use App\Config\Database;
use App\Config\Settings;
use App\Support\Logger;

/**
 * Emergency access in case the second factor is lost.
 *
 * The way is deliberately slow and strictly limited:
 * - 20 minutes waiting time before the link becomes valid at all
 * - one-time token, valid for 30 minutes, only the hash in the database
 * - at most 1 active request and 3 requests per day
 * - complete audit log
 */
final class Recovery
{
    public const WAIT_MINUTES     = 20;
    public const TTL_MINUTES      = 30;
    public const MAX_PER_DAY      = 3;

    /** The last cron run must not be older than this, otherwise the emergency mail stays put. */
    private const CRON_OVERDUE_SECONDS = 900;

    public static function isOverdue(int $lastRun, int $now): bool
    {
        return $now - $lastRun > self::CRON_OVERDUE_SECONDS;
    }

    /** The mail is sent by the cron job; without it nothing arrives. */
    public static function isCronOverdue(): bool
    {
        $data = json_decode((string) @file_get_contents(\App\Config\Config::storage('heartbeat.json')), true);

        return self::isOverdue((int) (is_array($data) ? ($data['timestamp'] ?? 0) : 0), time());
    }

    /**
     * Creates an emergency request.
     *
     * @return array{ok:bool,message:string,request_id:int}
     */
    public static function request(string $ip): array
    {
        $address = Settings::getString('admin.email', '');
        $verified = $address !== '' && Settings::getString('admin.email_verified_at', '') !== '';
        if (!$verified && EmergencyMailbox::selected() === null) {
            return [
                'ok'         => false,
                'message'    => \App\Support\Lang::t('x.no_confirmed_emergency_address_is_stored', 'No confirmed emergency address is stored.'),
                'request_id' => 0,
            ];
        }

        $active = (int) Database::fetchValue(
            "SELECT COUNT(*) FROM `emergency_requests` WHERE `status` IN ('pending','sent') AND `expires_at` > NOW()"
        );
        if ($active > 0) {
            return [
                'ok'         => false,
                'message'    => \App\Support\Lang::t('x.an_emergency_request_is_already_running', 'An emergency request is already running.'),
                'request_id' => 0,
            ];
        }

        $today = (int) Database::fetchValue(
            'SELECT COUNT(*) FROM `emergency_requests` WHERE `created_at` >= ?',
            [date('Y-m-d 00:00:00')]
        );
        if ($today >= self::MAX_PER_DAY) {
            return [
                'ok'         => false,
                'message'    => \App\Support\Lang::t('x.maximum_number_of_emergency_requests_for_tod', 'Maximum number of emergency requests for today reached.'),
                'request_id' => 0,
            ];
        }

        $token = bin2hex(random_bytes(32));
        $availableAt = date('Y-m-d H:i:s', time() + self::WAIT_MINUTES * 60);

        $id = Database::insert(
            'INSERT INTO `emergency_requests` (`token_hash`, `token_enc`, `status`, `available_at`, `expires_at`, `ip`) '
            . 'VALUES (?, ?, \'pending\', ?, ?, ?)',
            [
                hash('sha256', $token),
                \App\Security\Crypto::encrypt($token, 'emergency'),
                $availableAt,
                date('Y-m-d H:i:s', time() + self::TTL_MINUTES * 60),
                $ip,
            ]
        );

        Logger::info('log.emergency_requested', ['id' => $id, 'ip' => $ip]);

        return [
            'ok'         => true,
            'message'    => sprintf(\App\Support\Lang::t('x.emergency_access_will_be_unlocked_in', 'Emergency access will be unlocked in %d minutes.'), self::WAIT_MINUTES),
            'request_id' => $id,
        ];
    }

    /**
     * Returns the emergency requests that are due.
     *
     * @return array<int,array<string,mixed>>
     */
    public static function pending(): array
    {
        return Database::fetchAll(
            "SELECT `id`, `available_at`, `expires_at`, `ip`, `token_enc` FROM `emergency_requests` "
            . "WHERE `status` = 'pending' AND `available_at` <= NOW() AND `expires_at` > NOW()"
        );
    }

    /** Decrypts the token of a request (for sending the link). */
    public static function plainToken(int $id): ?string
    {
        $row = Database::fetchOne('SELECT `token_enc` FROM `emergency_requests` WHERE `id` = ?', [$id]);
        if ($row === null) {
            return null;
        }

        return \App\Security\Crypto::tryDecrypt((string) $row['token_enc'], 'emergency');
    }

    /** Marks a request as sent. */
    public static function markSent(int $id): void
    {
        Database::execute("UPDATE `emergency_requests` SET `status` = 'sent' WHERE `id` = ?", [$id]);
    }

    /**
     * Checks a release/emergency token and returns the target information.
     *
     * @return array{ok:bool,message:string,mailbox_id:int}
     */
    public static function consumeToken(string $token): array
    {
        $token = trim($token);
        if ($token === '' || !preg_match('/^[a-f0-9]{64}$/', $token)) {
            return ['ok' => false, 'message' => \App\Support\Lang::t('x.invalid_token', 'Invalid token.'), 'mailbox_id' => 0];
        }

        $row = Database::fetchOne(
            'SELECT `id`, `expires_at` FROM `emergency_requests` WHERE `token_hash` = ? AND `used_at` IS NULL '
            . 'AND `status` IN (\'pending\', \'sent\') AND `available_at` <= NOW()',
            [hash('sha256', $token)]
        );
        if ($row === null) {
            Logger::warning('log.emergency_invalid', ['hash' => hash('sha256', $token)]);
            return ['ok' => false, 'message' => \App\Support\Lang::t('x.token_unknown_or_already_used', 'Token unknown or already used.'), 'mailbox_id' => 0];
        }
        if (strtotime((string) $row['expires_at']) < time()) {
            Logger::warning('log.emergency_expired', ['id' => $row['id']]);
            return ['ok' => false, 'message' => \App\Support\Lang::t('x.token_expired', 'Token expired.'), 'mailbox_id' => 0];
        }

        Database::execute('UPDATE `emergency_requests` SET `status` = \'used\', `used_at` = NOW() WHERE `id` = ?', [(int) $row['id']]);
        Logger::info('log.emergency_used', ['id' => $row['id']]);

        return ['ok' => true, 'message' => '', 'mailbox_id' => 0];
    }

    /** Cleans up expired requests. */
    public static function cleanup(): int
    {
        return Database::execute(
            "UPDATE `emergency_requests` SET `status` = 'expired' WHERE `status` IN ('pending','sent') AND `expires_at` < NOW()"
        );
    }
}
