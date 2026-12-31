<?php

declare(strict_types=1);

namespace App\Security;

use App\Config\Database;
use App\Support\Request;

/**
 * Recognises browsers that have signed in to an account before.
 * Serves only the notice by mail, never as a substitute for the second factor.
 */
final class KnownDevice
{
    private const COOKIE = 'sf_device';
    private const DAYS = 365;

    /** Remembers this browser; true if it was new for the account. */
    public static function remember(int $userId): bool
    {
        $token = (string) ($_COOKIE[self::COOKIE] ?? '');
        if (preg_match('/^[a-f0-9]{64}$/', $token) !== 1) {
            $token = bin2hex(random_bytes(32));
        }
        if (PHP_SAPI !== 'cli' && !headers_sent()) {
            $params = session_get_cookie_params();
            setcookie(self::COOKIE, $token, ['expires' => time() + self::DAYS * 86400, 'path' => $params['path'], 'secure' => $params['secure'], 'httponly' => true, 'samesite' => 'Lax']);
        }
        $_COOKIE[self::COOKIE] = $token;

        // A separate hash per account: one browser can use several accounts.
        $hash = hash('sha256', $userId . ':' . $token);
        $now = date('Y-m-d H:i:s');
        $expires = date('Y-m-d H:i:s', time() + self::DAYS * 86400);
        $known = Database::fetchValue('SELECT COUNT(*) FROM `trusted_devices` WHERE `token_hash` = ? AND `expires_at` > NOW()', [$hash]);
        Database::execute(
            'INSERT INTO `trusted_devices` (`user_id`, `token_hash`, `label`, `ip`, `expires_at`, `last_used_at`) VALUES (?, ?, ?, ?, ?, ?) '
            . Database::onConflict(['token_hash']) . '`ip` = ?, `expires_at` = ?, `last_used_at` = ?',
            [$userId, $hash, self::describe(), Request::ip(), $expires, $now, Request::ip(), $expires, $now]
        );

        return (int) $known === 0;
    }

    /**
     * Browser and system in rough terms. Never the raw user agent: the person signing
     * in determines it and could use it to write links into the warning mail.
     */
    public static function describe(?string $agent = null): string
    {
        $agent ??= (string) ($_SERVER['HTTP_USER_AGENT'] ?? '');
        $find = static function (array $names) use ($agent): string {
            foreach ($names as $needle => $name) {
                if (stripos($agent, $needle) !== false) {
                    return $name;
                }
            }

            return '?';
        };

        return $find(['Edg' => 'Edge', 'OPR/' => 'Opera', 'Firefox' => 'Firefox', 'Chrome' => 'Chrome', 'Safari' => 'Safari'])
            . ' / ' . $find(['Android' => 'Android', 'iPhone' => 'iOS', 'iPad' => 'iOS', 'Windows' => 'Windows', 'Mac OS' => 'macOS', 'Linux' => 'Linux']);
    }
}
