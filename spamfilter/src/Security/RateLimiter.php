<?php

declare(strict_types=1);

namespace App\Security;

use App\Config\Database;
use App\Support\Logger;

/**
 * Rate limiting based on the table `login_attempts`.
 *
 * Used for the sign-in and, separately, for the second factor.
 */
final class RateLimiter
{
    public const MAX_LOGIN      = 5;
    public const MAX_ACCOUNT    = 10;
    public const MAX_SECOND_FACTOR = 5;
    public const WINDOW_MINUTES = 15;

    public static function tooMany(string $action, string $ip, int $max, int $windowMinutes = self::WINDOW_MINUTES): bool
    {
        $tooMany = self::count($action, $ip, $windowMinutes) >= $max;
        if ($tooMany) {
            Logger::warning('log.rate_limit', ['action' => $action, 'ip' => $ip]);
        }
        return $tooMany;
    }

    public static function count(string $action, string $ip, int $windowMinutes = self::WINDOW_MINUTES): int
    {
        $since = date('Y-m-d H:i:s', time() - $windowMinutes * 60);

        return (int) Database::fetchValue(
            'SELECT COUNT(*) FROM `login_attempts` WHERE `action` = ? AND `ip` = ? AND `attempted_at` >= ?',
            [$action, $ip, $since]
        );
    }

    public static function record(string $action, string $ip, bool $success): void
    {
        Database::execute(
            'INSERT INTO `login_attempts` (`action`, `ip`, `attempted_at`, `success`) VALUES (?, ?, ?, ?)',
            [$action, $ip, date('Y-m-d H:i:s'), $success ? 1 : 0]
        );
    }

    /** Removes the failed attempts (after a successful sign-in). */
    public static function clear(string $action, string $ip): void
    {
        Database::execute('DELETE FROM `login_attempts` WHERE `action` = ? AND `ip` = ?', [$action, $ip]);
    }

    /** Removes old entries (called in the maintenance run). */
    public static function cleanup(int $olderThanDays = 7): int
    {
        return Database::execute(
            'DELETE FROM `login_attempts` WHERE `attempted_at` < ?',
            [date('Y-m-d H:i:s', time() - $olderThanDays * 86400)]
        );
    }
}
