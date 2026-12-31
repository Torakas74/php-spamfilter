<?php

declare(strict_types=1);

namespace App\Security;

use App\Config\Database;
use App\Config\Settings;

/**
 * User accounts: one admin and invited users.
 */
final class Users
{
    public const DEFAULT_MAX_MAILBOXES = 5;
    public const INVITE_HOURS = 48;
    public const MIN_PASSWORD = 12;

    /** @return array<string,mixed>|null */
    public static function find(int $id): ?array
    {
        return Database::fetchOne('SELECT * FROM `users` WHERE `id` = ?', [$id]);
    }

    /** @return array<string,mixed>|null */
    public static function findByName(string $username): ?array
    {
        return Database::fetchOne('SELECT * FROM `users` WHERE `username` = ?', [self::normalizeName($username)]);
    }

    /**
     * Login name or email address. The address only counts if it is confirmed and
     * belongs to exactly one account.
     *
     * @return array<string,mixed>|null
     */
    public static function findByLogin(string $login): ?array
    {
        $user = self::findByName($login);
        $login = self::normalizeName($login);
        if ($user !== null || !str_contains($login, '@')) {
            return $user;
        }
        $matches = Database::fetchAll("SELECT * FROM `users` WHERE `role` <> 'admin' AND `email_verified_at` IS NOT NULL AND LOWER(`email`) = ?", [$login]);
        // The admin's address is confirmed by the admin's settings.
        if (Settings::getString('admin.email_verified_at', '') !== '' && self::normalizeName(Settings::getString('admin.email', '')) === $login) {
            $matches[] = self::admin();
        }

        return count($matches) === 1 ? $matches[0] : null;
    }

    /** @return array<string,mixed>|null */
    public static function admin(): ?array
    {
        return Database::fetchOne("SELECT * FROM `users` WHERE `role` = 'admin' ORDER BY `id` ASC");
    }

    /** @return array<int,array<string,mixed>> */
    public static function all(): array
    {
        return Database::fetchAll('SELECT * FROM `users` ORDER BY `role` ASC, `username` ASC');
    }

    public static function normalizeName(string $username): string
    {
        return mb_strtolower(trim($username), 'UTF-8');
    }

    public static function isValidName(string $username): bool
    {
        return preg_match('/^[a-z0-9._@-]{3,60}$/', self::normalizeName($username)) === 1;
    }

    public static function create(string $username, string $email, string $role = 'user', string $passwordHash = ''): int
    {
        return Database::insert(
            'INSERT INTO `users` (`username`, `email`, `role`, `password_hash`, `max_mailboxes`) VALUES (?, ?, ?, ?, ?)',
            [self::normalizeName($username), trim($email), $role === 'admin' ? 'admin' : 'user', $passwordHash, self::DEFAULT_MAX_MAILBOXES]
        );
    }

    public static function setPassword(int $id, string $password): void
    {
        if (strlen($password) < self::MIN_PASSWORD) {
            throw new \InvalidArgumentException(\App\Support\Lang::t('x.the_password_must_be_at_least_12_characters', 'The password must be at least 12 characters long.'));
        }
        self::storePasswordHash($id, password_hash($password, PASSWORD_ARGON2ID));
    }

    public static function storePasswordHash(int $id, string $hash): void
    {
        Database::execute('UPDATE `users` SET `password_hash` = ? WHERE `id` = ?', [$hash, $id]);
    }

    /**
     * Condition for queries on `mailboxes`: mailboxes of locked users are idle.
     * Those not yet assigned (user_id 0) keep running.
     */
    public const ACTIVE_OWNER_SQL = '`user_id` NOT IN (SELECT `id` FROM `users` WHERE `active` = 0)';

    public static function setActive(int $id, bool $active): void
    {
        // The admin cannot be locked, otherwise nobody could get in any more.
        Database::execute("UPDATE `users` SET `active` = ? WHERE `id` = ? AND `role` <> 'admin'", [$active ? 1 : 0, $id]);
    }

    public static function delete(int $id): bool
    {
        $user = self::find($id);
        if ($user === null || $user['role'] === 'admin') {
            return false;
        }
        // Mailboxes, logs and learned data disappear with the account.
        foreach (Database::fetchAll('SELECT `id` FROM `mailboxes` WHERE `user_id` = ?', [$id]) as $mailbox) {
            if (!\App\Support\MailboxRemover::delete((int) $mailbox['id'])) {
                return false; // is being processed right now
            }
        }
        Database::execute('DELETE FROM `rules` WHERE `scope` = \'user\' AND `user_id` = ?', [$id]);
        self::resetSecondFactor($id);
        Database::execute('DELETE FROM `user_tokens` WHERE `user_id` = ?', [$id]);
        Database::execute('DELETE FROM `user_settings` WHERE `user_id` = ?', [$id]);
        Database::execute('DELETE FROM `users` WHERE `id` = ?', [$id]);

        return true;
    }

    /** Removes TOTP, passkeys, recovery codes and remembered devices. */
    public static function resetSecondFactor(int $id): void
    {
        Database::execute(
            'UPDATE `users` SET `totp_enabled` = 0, `totp_secret_enc` = NULL, `totp_pending_secret_enc` = NULL, '
            . '`totp_pending_at` = 0, `totp_last_step` = 0, `totp_reset_required` = 0 WHERE `id` = ?',
            [$id]
        );
        foreach (['webauthn_credentials', 'totp_recovery_codes', 'trusted_devices'] as $table) {
            Database::execute("DELETE FROM `$table` WHERE `user_id` = ?", [$id]);
        }
    }

    /** New one-time link from the admin; older ones become invalid. */
    public static function createInvite(int $userId): string
    {
        return self::createToken($userId);
    }

    /**
     * @param string $purpose invite (admin, invalidates all older links),
     *                        password or factor (requested oneself, replaces only its own kind)
     */
    public static function createToken(int $userId, string $purpose = 'invite', bool $resetFactor = false, ?string $sentTo = null): string
    {
        $token = bin2hex(random_bytes(32));
        if ($purpose === 'invite') {
            self::deleteTokens($userId);
        } else {
            // Otherwise anyone who knows the name could invalidate an invitation.
            Database::execute('DELETE FROM `user_tokens` WHERE `user_id` = ? AND `purpose` = ?', [$userId, $purpose]);
        }
        Database::execute(
            'INSERT INTO `user_tokens` (`user_id`, `token_hash`, `expires_at`, `purpose`, `reset_factor`, `sent_to`) VALUES (?, ?, ?, ?, ?, ?)',
            [$userId, hash('sha256', $token), date('Y-m-d H:i:s', time() + self::INVITE_HOURS * 3600), $purpose, $resetFactor ? 1 : 0, $sentTo]
        );

        return $token;
    }

    public static function deleteTokens(int $userId): void
    {
        Database::execute('DELETE FROM `user_tokens` WHERE `user_id` = ?', [$userId]);
    }

    /** @return array<string,mixed>|null the user including purpose, reset_factor and sent_to, if the link is still valid */
    public static function findByToken(string $token): ?array
    {
        if (preg_match('/^[a-f0-9]{64}$/', $token) !== 1) {
            return null;
        }

        return Database::fetchOne(
            'SELECT u.*, t.`purpose`, t.`reset_factor`, t.`sent_to` FROM `user_tokens` t JOIN `users` u ON u.`id` = t.`user_id` '
            . 'WHERE t.`token_hash` = ? AND t.`used_at` IS NULL AND t.`expires_at` > NOW() AND u.`active` = 1',
            [hash('sha256', $token)]
        );
    }

    public static function consumeInvite(string $token): bool
    {
        return Database::execute(
            'UPDATE `user_tokens` SET `used_at` = NOW() WHERE `token_hash` = ? AND `used_at` IS NULL',
            [hash('sha256', $token)]
        ) === 1;
    }

    /**
     * The admin has no mailboxes: existing ones go to the first user during the
     * changeover, "benutzer" is created if needed. Runs exactly once, so that an
     * orphaned mailbox never silently falls to someone later.
     */
    public static function adoptMailboxes(): void
    {
        if (Settings::getBool('multiuser.mailboxes_adopted', false)) {
            return;
        }
        $orphans = (int) Database::fetchValue('SELECT COUNT(*) FROM `mailboxes` WHERE `user_id` = 0');
        if ($orphans > 0) {
            $user = Database::fetchOne('SELECT `id` FROM `users` WHERE `role` = \'user\' ORDER BY `id` LIMIT 1');
            $id = $user !== null ? (int) $user['id'] : self::create('benutzer', '');
            Database::execute('UPDATE `mailboxes` SET `user_id` = ? WHERE `user_id` = 0', [$id]);
            Database::execute('UPDATE `users` SET `max_mailboxes` = ? WHERE `id` = ? AND `max_mailboxes` < ?', [$orphans, $id, $orphans]);
        }
        Settings::set('multiuser.mailboxes_adopted', true);
    }

    public static function setVerifiedEmail(int $id, string $email): void
    {
        Database::execute('UPDATE `users` SET `email` = ?, `email_verified_at` = NOW() WHERE `id` = ?', [$email, $id]);
    }

    /** Confirmed address of an active user, otherwise null. */
    public static function verifiedEmail(int $id): ?string
    {
        $user = self::find($id);

        return $user !== null && (int) $user['active'] === 1 && ($user['email_verified_at'] ?? null) !== null && $user['email'] !== ''
            ? (string) $user['email'] : null;
    }

    public static function rename(int $id, string $username): bool
    {
        $other = self::findByName($username);
        if (!self::isValidName($username) || ($other !== null && (int) $other['id'] !== $id)) {
            return false;
        }
        Database::execute('UPDATE `users` SET `username` = ? WHERE `id` = ?', [self::normalizeName($username), $id]);

        return true;
    }

    /**
     * Takes over the previous single admin (password and 2FA from `settings`) as the
     * first user. Has no effect once an admin exists.
     */
    public static function adoptAdmin(): void
    {
        $hash = Settings::getString('admin_password_hash', '');
        if ($hash === '' || self::admin() !== null) {
            return;
        }

        $pdo = Database::pdo();
        $pdo->beginTransaction();
        try {
            $id = self::create('admin', Settings::getString('admin.email', ''), 'admin', $hash);
            Database::execute(
                'UPDATE `users` SET `totp_enabled` = ?, `totp_secret_enc` = ?, `totp_last_step` = ?, `totp_reset_required` = ? WHERE `id` = ?',
                [
                    Settings::getBool('totp.enabled', false) ? 1 : 0,
                    Settings::getString('totp.secret_enc', '') ?: null,
                    Settings::getInt('totp.last_used_step', 0),
                    Settings::getBool('totp.reset_required', false) ? 1 : 0,
                    $id,
                ]
            );
            foreach (['webauthn_credentials', 'totp_recovery_codes', 'trusted_devices'] as $table) {
                Database::execute("UPDATE `$table` SET `user_id` = ? WHERE `user_id` = 0", [$id]);
            }
            foreach (['admin_password_hash', 'totp.enabled', 'totp.secret_enc', 'totp.last_used_step', 'totp.last_used_at',
                'totp.reset_required', 'totp.pending_secret_enc', 'totp.pending_created_at', 'totp.verified_at'] as $key) {
                Settings::delete($key);
            }
            $pdo->commit();
        } catch (\Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
    }
}
