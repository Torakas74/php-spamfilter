<?php

declare(strict_types=1);

namespace App\Security;

use App\Config\Database;

/**
 * Two-factor authentication (TOTP) per user.
 *
 * Important: 2FA only counts as active once a valid confirmation code has been
 * entered. A half set up 2FA cannot lock anyone out.
 */
final class TwoFactor
{
    private const AAD            = 'totp';
    private const PENDING_TTL    = 900;   // 15 minutes
    private const RECOVERY_COUNT = 10;

    public static function isEnabled(int $userId): bool
    {
        $user = Users::find($userId);

        return $user !== null && (int) $user['totp_enabled'] === 1 && (string) $user['totp_secret_enc'] !== '';
    }

    public static function isPending(int $userId): bool
    {
        $pending = (int) (Users::find($userId)['totp_pending_at'] ?? 0);
        if ($pending === 0) {
            return false;
        }
        if ((time() - $pending) > self::PENDING_TTL) {
            self::cancelSetup($userId);

            return false;
        }

        return true;
    }

    /**
     * Starts the setup and returns secret, URI and recovery codes.
     *
     * @return array{secret:string,uri:string,recovery_codes:array<int,string>}
     */
    public static function startSetup(int $userId): array
    {
        $secret = Totp::generateSecret();
        Database::execute(
            'UPDATE `users` SET `totp_pending_secret_enc` = ?, `totp_pending_at` = ? WHERE `id` = ?',
            [Crypto::encrypt($secret, self::AAD . '-pending'), time(), $userId]
        );

        return [
            'secret'         => $secret,
            'uri'            => Totp::provisioningUri($secret, (string) (Users::find($userId)['username'] ?? '')),
            'recovery_codes' => self::regenerateRecoveryCodes($userId),
        ];
    }

    /** Confirms the setup with a valid code. */
    public static function confirmSetup(int $userId, string $code): bool
    {
        if (!self::isPending($userId)) {
            return false;
        }
        $secret = Crypto::tryDecrypt((string) (Users::find($userId)['totp_pending_secret_enc'] ?? ''), self::AAD . '-pending');
        if ($secret === null || !Totp::verify($secret, $code)) {
            return false;
        }

        Database::execute(
            'UPDATE `users` SET `totp_secret_enc` = ?, `totp_enabled` = 1, `totp_reset_required` = 0, `totp_last_step` = 0, '
            . '`totp_pending_secret_enc` = NULL, `totp_pending_at` = 0 WHERE `id` = ?',
            [Crypto::encrypt($secret, self::AAD), $userId]
        );

        return true;
    }

    public static function cancelSetup(int $userId): void
    {
        Database::execute('UPDATE `users` SET `totp_pending_secret_enc` = NULL, `totp_pending_at` = 0 WHERE `id` = ?', [$userId]);
    }

    /**
     * Checks a TOTP code with replay protection.
     */
    public static function verifyCode(int $userId, string $code): bool
    {
        if (!self::isEnabled($userId)) {
            \App\Support\Logger::debug('log.2fa_inactive');
            return false;
        }
        $user = Users::find($userId) ?? [];
        $secret = Crypto::tryDecrypt((string) ($user['totp_secret_enc'] ?? ''), self::AAD);
        if ($secret === null) {
            \App\Support\Logger::error('log.2fa_secret_failed');
            return false;
        }

        $digits = preg_replace('/\D/', '', $code) ?? '';
        if ($digits === '') {
            return false;
        }

        $lastUsed = (int) ($user['totp_last_step'] ?? 0);

        for ($offset = -1; $offset <= 1; $offset++) {
            $timestamp = time() + $offset * 30;
            $candidate = Totp::codeAt($secret, $timestamp);
            if ($candidate === '' || !hash_equals($candidate, $digits)) {
                continue;
            }

            $step = intdiv($timestamp, 30);
            if ($step <= $lastUsed) {
                \App\Support\Logger::warning('log.2fa_replay');
                return false; // time step already used
            }

            Database::execute('UPDATE `users` SET `totp_last_step` = ? WHERE `id` = ?', [$step, $userId]);

            return true;
        }

        return false;
    }

    /** Disables TOTP. Requires the password AND the current code. */
    public static function disable(int $userId, string $password, string $code): bool
    {
        $hash = (string) (Users::find($userId)['password_hash'] ?? '');
        if ($hash === '' || !password_verify($password, $hash)) {
            return false;
        }
        if (!self::verifyCode($userId, $code)) {
            return false;
        }

        Database::execute('UPDATE `users` SET `totp_enabled` = 0, `totp_secret_enc` = NULL, `totp_last_step` = 0 WHERE `id` = ?', [$userId]);
        Database::execute('DELETE FROM `totp_recovery_codes` WHERE `user_id` = ?', [$userId]);

        return true;
    }

    public static function recoveryCodesRemaining(int $userId): int
    {
        return (int) Database::fetchValue(
            'SELECT COUNT(*) FROM `totp_recovery_codes` WHERE `used_at` IS NULL AND `user_id` = ?',
            [$userId]
        );
    }

    /**
     * Generates new recovery codes (only the hash is stored).
     *
     * @return array<int,string>
     */
    public static function regenerateRecoveryCodes(int $userId): array
    {
        Database::execute('DELETE FROM `totp_recovery_codes` WHERE `user_id` = ?', [$userId]);

        $codes = [];
        for ($i = 0; $i < self::RECOVERY_COUNT; $i++) {
            $code = strtoupper(bin2hex(random_bytes(5)));
            $formatted = substr($code, 0, 5) . '-' . substr($code, 5);
            $codes[] = $formatted;
            Database::execute(
                'INSERT INTO `totp_recovery_codes` (`user_id`, `code_hash`) VALUES (?, ?)',
                [$userId, hash('sha256', self::normalizeRecoveryCode($formatted))]
            );
        }

        return $codes;
    }

    public static function useRecoveryCode(int $userId, string $code): bool
    {
        $normalized = self::normalizeRecoveryCode($code);
        if ($normalized === '') {
            return false;
        }

        // One step: the same code can only be used once, even concurrently.
        return Database::execute(
            'UPDATE `totp_recovery_codes` SET `used_at` = NOW() WHERE `user_id` = ? AND `code_hash` = ? AND `used_at` IS NULL',
            [$userId, hash('sha256', $normalized)]
        ) === 1;
    }

    private static function normalizeRecoveryCode(string $code): string
    {
        return strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $code) ?? '');
    }
}
