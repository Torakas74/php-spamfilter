<?php

declare(strict_types=1);

namespace App\Cron;

use App\Config\Settings;

/**
 * Decides which side task is done along with the main run, so that a single cron
 * job is enough. The daily report is not among them: it checks by itself, per
 * mailbox, whether it is due.
 */
final class Scheduler
{
    public const JOBS = ['update-lists', 'update-rules', 'maintenance'];

    /** Retry after an attempt at the earliest this many seconds later. */
    private const RETRY_AFTER = 3600;

    public static function enabled(): bool
    {
        return Settings::getBool('schedule.auto', true);
    }

    public static function hour(string $job): int
    {
        $default = ['update-lists' => 3, 'update-rules' => 4, 'maintenance' => 4][$job] ?? 3;

        return max(0, min(23, Settings::getInt('schedule.' . $job . '.hour', $default)));
    }

    /** Weekday of the maintenance, 0 = Sunday. */
    public static function weekday(): int
    {
        return max(0, min(6, Settings::getInt('schedule.maintenance.weekday', 0)));
    }

    /** Latest slot before or equal to $now; $weekday null = daily. */
    public static function lastOccurrence(int $now, int $hour, ?int $weekday = null): int
    {
        $time = (int) strtotime(date('Y-m-d', $now) . sprintf(' %02d:00:00', $hour));
        while ($time > $now || ($weekday !== null && (int) date('w', $time) !== $weekday)) {
            $time = (int) strtotime('-1 day', $time);
        }

        return $time;
    }

    public static function isDue(int $occurrence, ?int $lastSuccess, ?int $lastAttempt, int $now): bool
    {
        if ($lastSuccess !== null && $lastSuccess >= $occurrence) {
            return false;
        }

        return $lastAttempt === null || $now - $lastAttempt >= self::RETRY_AFTER;
    }

    public static function lastSuccess(string $job): ?int
    {
        $heartbeat = WebCron::readHeartbeat($job);
        $time = $heartbeat !== null && ($heartbeat['ok'] ?? false) ? (int) ($heartbeat['timestamp'] ?? 0) : 0;
        // Maintenance deletes old spam mails. Without a previous run it therefore waits
        // for the next slot instead of starting immediately.
        if ($job === 'maintenance') {
            $since = Settings::getInt('schedule.maintenance.since', 0);
            if ($since === 0) {
                $since = time();
                Settings::set('schedule.maintenance.since', (string) $since);
            }
            $time = max($time, $since);
        }

        return $time > 0 ? $time : null;
    }

    /** The due task that has gone untried the longest. */
    public static function nextDue(int $now): ?string
    {
        $due = [];
        foreach (self::JOBS as $job) {
            $occurrence = self::lastOccurrence($now, self::hour($job), $job === 'maintenance' ? self::weekday() : null);
            $attempt = Settings::getInt('schedule.attempt.' . $job, 0);
            if (self::isDue($occurrence, self::lastSuccess($job), $attempt > 0 ? $attempt : null, $now)) {
                $due[$job] = $attempt;
            }
        }
        asort($due);

        return array_key_first($due);
    }

    public static function noteAttempt(string $job, int $now): void
    {
        Settings::set('schedule.attempt.' . $job, (string) $now);
    }
}
