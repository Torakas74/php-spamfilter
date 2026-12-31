<?php

declare(strict_types=1);

namespace App\Cron;

use App\Config\Config;
use App\Config\Settings;
use App\Support\Logger;

/**
 * Cron jobs over HTTP (for hosts where cron jobs can only be called via URL).
 *
 * Security:
 *  - The token (32 bytes, hex) is only stored in the database table `settings`
 *    (key `cron.token`) and only shown to signed-in admins.
 *  - Alternatively the key can be set in `config/local.php` as APP_CRON_KEY;
 *    that one is never shown in the interface.
 *  - Constant-time comparison (hash_equals).
 *  - Key from the X-Cron-Key header, Authorization: Bearer or the POST field
 *    `key` (does not end up in the URL/logs); ?token=… only as a fallback for
 *    hosts whose URL field sends no headers/POST data.
 *  - Rate limit: 10 failed attempts per IP within 15 minutes (table
 *    login_attempts).
 *  - Every job has its own lock (flock) – parallel calls are rejected, not
 *    executed twice.
 *  - Heartbeat per job (storage/heartbeat-<job>.json).
 */
final class WebCron
{
    public const TOKEN_KEY = 'cron.token';

    /** @var array<string,string> */
    public const JOBS = [
        'cron'         => 'Main run: filter mailboxes (every 15 minutes)',
        'update-lists' => 'Update spam lists (daily)',
        'update-rules' => 'Update SpamAssassin rules (daily)',
        'daily-report' => 'Send daily report (checked hourly)',
        'maintenance'  => 'Maintenance: cleanup, retention, rotation (weekly)',
    ];

    public const MAX_FAILURES = 10;
    public const FAILURE_WINDOW_MINUTES = 15;

    public static function isValidJob(string $job): bool
    {
        return array_key_exists($job, self::JOBS);
    }

    /** Key from config/local.php (APP_CRON_KEY), if set. */
    public static function configKey(): string
    {
        $value = trim((string) Config::get('APP_CRON_KEY', ''));

        return $value;
    }

    /**
     * Creates a new key (if none exists) and returns it.
     * Only called in the admin interface.
     */
    public static function token(): string
    {
        $token = Settings::getString(self::TOKEN_KEY, '');
        if ($token === '') {
            $token = self::generate();
            Settings::set(self::TOKEN_KEY, $token);
        }

        return $token;
    }

    /** Generate a new key (the old one becomes invalid). */
    public static function regenerate(): string
    {
        $token = self::generate();
        Settings::set(self::TOKEN_KEY, $token);

        return $token;
    }

    public static function generate(): string
    {
        return bin2hex(random_bytes(32));
    }

    /**
     * Checks a given key against the valid one.
     * Valid is the database key or (if set) APP_CRON_KEY.
     * An empty key is never valid.
     */
    public static function verify(?string $provided, ?string $expectedDb = null): bool
    {
        $provided = trim((string) $provided);
        if ($provided === '' || strlen($provided) < 16) {
            return false;
        }

        $valid = [];
        if ($expectedDb !== null) {
            $valid[] = $expectedDb;
        } else {
            $valid[] = Settings::getString(self::TOKEN_KEY, '');
        }
        $configKey = self::configKey();
        if ($configKey !== '') {
            $valid[] = $configKey;
        }

        foreach ($valid as $candidate) {
            if ($candidate !== '' && hash_equals($candidate, $provided)) {
                return true;
            }
        }

        Logger::warning('log.cron_auth_failed');
        return false;
    }

    /**
     * Reads the key from the request:
     *  - header X-Cron-Key (or Authorization: Bearer …)
     *  - POST field `key`
     *  - query ?token=… (only as a fallback, e.g. if the host sends no POST data)
     */
    public static function keyFromRequest(array $server, array $post, array $get): string
    {
        $header = (string) ($server['HTTP_X_CRON_KEY'] ?? '');
        if ($header === '') {
            $auth = (string) ($server['HTTP_AUTHORIZATION'] ?? '');
            if (stripos($auth, 'Bearer ') === 0) {
                $header = trim(substr($auth, 7));
            }
        }
        if ($header !== '') {
            return $header;
        }
        if (isset($post['key']) && is_string($post['key']) && trim($post['key']) !== '') {
            return trim($post['key']);
        }
        if (isset($get['token']) && is_string($get['token']) && trim($get['token']) !== '') {
            return trim($get['token']);
        }

        return '';
    }

    /** URL of a job for the cron configuration at the host. */
    public static function jobUrl(string $baseUrl, string $job): string
    {
        return rtrim($baseUrl, '/') . '/cron.php?job=' . rawurlencode($job);
    }

    /**
     * Write the heartbeat of a job.
     *
     * The fields "last_trigger" / "last_trigger_at" (who triggered the job last:
     * url, admin, cli) are kept if they are not passed in – that way the job does
     * not overwrite them when it finishes.
     *
     * @param array<string,mixed> $data
     */
    public static function writeHeartbeat(string $job, array $data): void
    {
        if (!self::isValidJob($job)) {
            return;
        }
        $previous = self::readHeartbeat($job) ?? [];
        foreach (['last_trigger', 'last_trigger_at'] as $field) {
            if (!array_key_exists($field, $data) && array_key_exists($field, $previous)) {
                $data[$field] = $previous[$field];
            }
        }
        $dir = Config::storage();
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        $data['job'] = $job;
        $data['timestamp'] = (int) ($data['timestamp'] ?? time());
        @file_put_contents(self::heartbeatFile($job), (string) json_encode($data, JSON_UNESCAPED_UNICODE), LOCK_EX);
    }

    /** @return array<string,mixed>|null */
    public static function readHeartbeat(string $job): ?array
    {
        if (!self::isValidJob($job)) {
            return null;
        }
        $file = self::heartbeatFile($job);
        if (!is_file($file)) {
            return null;
        }
        $decoded = json_decode((string) @file_get_contents($file), true);

        return is_array($decoded) ? $decoded : null;
    }

    public static function heartbeatFile(string $job): string
    {
        return Config::storage('heartbeat-' . $job . '.json');
    }

    /**
     * Checks whether the request is a particular execution of cron.php
     * (e.g. "url" from the host's cron or "admin" from the button in the interface).
     * Updates the heartbeat field "last_trigger" in the process.
     */
    public static function noteTrigger(string $job, string $source): void
    {
        $current = self::readHeartbeat($job) ?? [];
        $current['last_trigger'] = $source;
        $current['last_trigger_at'] = time();
        if (!isset($current['timestamp'])) {
            $current['timestamp'] = 0;
        }
        // Write before the job: the job itself afterwards only overwrites
        // timestamp/ok/summary – the trigger fields are kept.
        self::writeHeartbeat($job, $current);
    }

    /**
     * Age of the last execution in seconds (null if it never ran).
     */
    public static function age(string $job): ?int
    {
        $heartbeat = self::readHeartbeat($job);
        if ($heartbeat === null) {
            return null;
        }
        $timestamp = (int) ($heartbeat['timestamp'] ?? 0);

        return $timestamp > 0 ? max(0, time() - $timestamp) : null;
    }

    /**
     * Base URL of the public area (…/public) as used in the interface:
     * the setting `app.base_url`, otherwise the automatically detected URL.
     */
    public static function publicBaseUrl(): string
    {
        $configured = trim(Settings::getString('app.base_url', ''));

        return rtrim($configured !== '' ? $configured : Config::baseUrl(), '/');
    }

    /**
     * All paths of interest for the status page: job, URL suffix.
     *
     * @return array<string,string>
     */
    public static function jobUrls(string $baseUrl): array
    {
        $out = [];
        foreach (self::JOBS as $job => $label) {
            $label = \App\Support\Lang::t('job.' . $job, $label);
            $out[$job] = self::jobUrl($baseUrl, $job);
        }

        return $out;
    }

    /** Builds the complete cron line for the host (without the key – that is only shown when signed in). */
    public static function cronLine(string $url, string $token): string
    {
        return 'curl -sS -X POST -H "X-Cron-Key: ' . $token . '" "' . $url . '"';
    }

    /**
     * Alternative line without a header: key in the POST field `key`
     * (works wherever curl is available but headers are rejected).
     */
    public static function cronLinePost(string $url, string $token): string
    {
        return 'curl -sS -X POST --data-urlencode "key=' . $token . '" "' . $url . '"';
    }

    /** Recommended schedules per job (for display in the interface). */
    public static function schedule(string $job): string
    {
        return match ($job) {
            'cron'         => \App\Support\Lang::t('x.every_15_minutes_15', 'every 15 minutes (*/15 * * * *)'),
            'update-lists' => \App\Support\Lang::t('x.daily_03_17_17_3', 'daily 03:17 (17 3 * * *)'),
            'update-rules' => \App\Support\Lang::t('x.daily_04_41_41_4', 'daily 04:41 (41 4 * * *)'),
            'daily-report' => \App\Support\Lang::t('x.hourly_0', 'hourly (0 * * * *)'),
            'maintenance'  => \App\Support\Lang::t('x.sundays_04_23_23_4_0', 'Sundays 04:23 (23 4 * * 0)'),
            default        => '',
        };
    }
}
