<?php

declare(strict_types=1);

namespace App\Support;

use App\Blacklist\SourceLoader;
use App\Blacklist\SourceRegistry;
use App\Config\Config;
use App\Config\Database;
use App\Cron\WebCron;
use App\Security\Crypto;
use App\Security\Totp;

/**
 * Self-test of the installation. Runs via CLI (bin/selftest.php) and through the
 * status page.
 */
final class SelfTest
{
    /**
     * @return array<int,array{name:string,ok:bool,info:string}>
     */
    public static function run(bool $checkMailboxes = true): array
    {
        $results = [];

        // 1) Encryption
        try {
            $cipher = Crypto::encrypt('Prüftext', 'selftest');
            $plain = Crypto::decrypt($cipher, 'selftest');
            $ok = $plain === 'Prüftext';
            $results[] = ['name' => \App\Support\Lang::t('x.encryption_aes_256_gcm', 'Encryption (AES-256-GCM)'), 'ok' => $ok, 'info' => $ok ? \App\Support\Lang::t('x.encryption_round_trip_successful', 'Encryption round trip successful') : \App\Support\Lang::t('x.decryption_error', 'Decryption error')];
        } catch (\Throwable $e) {
            $results[] = ['name' => \App\Support\Lang::t('x.encryption_aes_256_gcm', 'Encryption (AES-256-GCM)'), 'ok' => false, 'info' => $e->getMessage()];
        }

        // 2) TOTP
        $ok = Totp::selfTest();
        $results[] = [
            'name' => 'TOTP (RFC 6238)',
            'ok'   => $ok,
            'info' => $ok ? \App\Support\Lang::t('x.test_vectors_match', 'Test vectors match') : \App\Support\Lang::t('x.test_vectors_differ', 'Test vectors do not match'),
        ];

        // 3) Database
        try {
            Database::fetchValue('SELECT 1');
            $results[] = ['name' => \App\Support\Lang::t('x.database', 'Database'), 'ok' => true, 'info' => \App\Support\Lang::t('x.connection_successful', 'Connection successful')];
        } catch (\Throwable $e) {
            $results[] = ['name' => \App\Support\Lang::t('x.database', 'Database'), 'ok' => false, 'info' => $e->getMessage()];
        }

        // 4) Storage
        $dir = Config::storage();
        $writable = is_dir($dir) && is_writable($dir);
        $results[] = [
            'name' => \App\Support\Lang::t('x.storage_dir', 'Storage directory'),
            'ok'   => $writable,
            'info' => sprintf($writable ? \App\Support\Lang::t('x.is_writable', '%s is writable') : \App\Support\Lang::t('x.is_not_writable', '%s is not writable'), $dir),
        ];

        // 5) Lists
        foreach (SourceRegistry::all() as $name => $source) {
            if (!SourceLoader::exists($name)) {
                continue;
            }
            $age = SourceLoader::age($name) ?? 0;
            $ok = $age < 3 * 86400;
            $results[] = [
                'name' => sprintf(\App\Support\Lang::t('x.list', 'List %s'), $name),
                'ok'   => $ok,
                'info' => $age > 86400
                    ? sprintf(\App\Support\Lang::t('selftest.age_days', 'Age: %d days'), round($age / 86400))
                    : sprintf(\App\Support\Lang::t('selftest.age_hours', 'Age: %d hours'), round($age / 3600)),
            ];
        }

        // 6) Cron heartbeat
        $heartbeatFile = Config::storage('heartbeat.json');
        if (is_file($heartbeatFile)) {
            $data = json_decode((string) @file_get_contents($heartbeatFile), true);
            $timestamp = is_array($data) ? (int) ($data['timestamp'] ?? 0) : 0;
            $age = time() - $timestamp;
            $duration = $age < 1800
                ? sprintf(\App\Support\Lang::t('duration.minutes', '%d minutes'), round($age / 60))
                : sprintf(\App\Support\Lang::t('duration.hours', '%s hours'), round($age / 3600, 1));
            $cronInfo = sprintf(\App\Support\Lang::t('x.last_run_before', 'Last run %s ago'), $duration);
            $trigger = WebCron::readHeartbeat('cron')['last_trigger'] ?? '';
            if ($trigger === 'url') {
                $cronInfo .= ' ' . \App\Support\Lang::t('x.web_cron_url', '(web cron via URL)');
            }
            $results[] = [
                'name' => 'Cronjob',
                'ok'   => $age < 1800,
                'info' => $cronInfo,
            ];
        } else {
            $results[] = ['name' => 'Cronjob', 'ok' => false, 'info' => \App\Support\Lang::t('x.no_run_recorded_yet', 'No run recorded yet')];
        }

        // 6b) The other web/CLI jobs (only if they have run before – a freshly installed
        //     system has no heartbeat for them yet)
        foreach (['update-lists', 'daily-report', 'maintenance'] as $job) {
            $hb = WebCron::readHeartbeat($job);
            $age = WebCron::age($job);
            if ($hb === null || $age === null) {
                continue;
            }
            $interval = Page::expectedInterval($job);
            $ok = (bool) ($hb['ok'] ?? true) && $age < $interval;
            $results[] = [
                'name' => 'Cronjob ' . $job,
                'ok'   => $ok,
                'info' => sprintf(
                    $ok ? \App\Support\Lang::t('x.last_run_before', 'Last run %s ago') : \App\Support\Lang::t('x.overdue_error_last_run_before', 'Overdue/error – last run %s ago'),
                    $age < 3600
                        ? sprintf(\App\Support\Lang::t('duration.minutes', '%d minutes'), max(1, (int) round($age / 60)))
                        : sprintf(\App\Support\Lang::t('duration.hours', '%s hours'), round($age / 3600, 1))
                ),
            ];
        }

        // 7) IMAP per mailbox
        if ($checkMailboxes) {
            try {
                $mailboxes = Database::fetchAll('SELECT * FROM `mailboxes` WHERE `enabled` = 1');
                foreach ($mailboxes as $mailbox) {
                    try {
                        $service = \App\Imap\ImapService::forMailbox($mailbox);
                        $folders = $service->listFolders();
                        $service->close();
                        $results[] = [
                            'name' => 'IMAP ' . $mailbox['name'],
                            'ok'   => true,
                            'info' => sprintf(\App\Support\Lang::t('x.folders_found', '%d folders found'), count($folders)),
                        ];
                    } catch (\Throwable $e) {
                        $results[] = ['name' => 'IMAP ' . $mailbox['name'], 'ok' => false, 'info' => $e->getMessage()];
                    }
                }
            } catch (\Throwable $e) {
                $results[] = ['name' => 'IMAP', 'ok' => false, 'info' => $e->getMessage()];
            }
        }

        // 8) PHP version
        $results[] = [
            'name' => 'PHP-Version',
            'ok'   => PHP_VERSION_ID >= 80200,
            'info' => PHP_VERSION . ' (CLI: ' . PHP_BINARY . ')',
        ];

        return $results;
    }
}
