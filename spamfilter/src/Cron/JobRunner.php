<?php

declare(strict_types=1);

namespace App\Cron;

use App\Config\Config;
use App\Config\Database;
use App\Config\Settings;
use App\Report\DailyReport;
use App\Security\Recovery;
use App\Spam\MailboxRunner;
use App\Support\Logger;
use App\Support\MailboxErrors;
use App\Support\Request;
use App\Spam\SA\ArchiveVerifier;

/**
 * Runs a cron job and returns a short summary.
 */
final class JobRunner
{
    /** Seconds after which a run starts no new work. */
    public const DEFAULT_TIME_BUDGET = 240.0;

    /**
     * @return array{ok:bool,summary:string,lines:array<int,string>}
     */
    public static function run(string $job, bool $force = false): array
    {
        $outer = Logger::context(['run' => Logger::newRunId()]);
        try {
            return self::dispatch($job, $force);
        } finally {
            Logger::restore($outer);
        }
    }

    /** @return array{ok:bool,summary:string,lines:array<int,string>} */
    private static function dispatch(string $job, bool $force): array
    {
        return match ($job) {
            'cron'         => self::runScheduled(),
            'update-lists' => self::runUpdateLists(),
            'update-rules' => self::runUpdateRules(),
            'daily-report' => self::runDailyReport($force),
            'maintenance'  => self::runMaintenance(),
            default        => ['ok' => false, 'summary' => sprintf(\App\Support\Lang::t('x.unknown_job', 'Unknown job: %s'), $job), 'lines' => []],
        };
    }

    /**
     * Main run and then whatever is due according to the schedule: the daily report
     * and at most one further task, so that a call does not take too long.
     * The mailboxes always come first.
     *
     * @return array{ok:bool,summary:string,lines:array<int,string>}
     */
    private static function runScheduled(): array
    {
        $result = self::runMain();
        if (!Scheduler::enabled() || $result['lines'] === []) {
            return $result; // switched off, or another run is active
        }

        // The time limit of the last mailbox shall not apply to the tasks.
        @set_time_limit(0);
        @ini_set('max_execution_time', '0');

        $jobs = ['daily-report'];
        $due = Scheduler::nextDue(time());
        if ($due !== null) {
            $jobs[] = $due;
        }
        foreach ($jobs as $job) {
            if ($job !== 'daily-report') {
                Scheduler::noteAttempt($job, time());
                Logger::info('log.schedule_run', ['job' => $job]);
            }
            try {
                $extra = self::dispatch($job, false);
                $result['lines'][] = $job . ': ' . $extra['summary'];
                $result['ok'] = $result['ok'] && $extra['ok'];
            } catch (\Throwable $e) {
                Logger::error('log.schedule_failed', ['job' => $job, 'error' => $e->getMessage()]);
                $result['lines'][] = $job . ': ' . $e->getMessage();
                $result['ok'] = false;
            }
            Logger::channel('cron');
        }

        return $result;
    }

    /** @return array{ok:bool,summary:string,lines:array<int,string>} */
    private static function runMain(): array
    {
        Logger::channel('cron');
        $lines = [];

        $lockDir = Config::storage('locks');
        if (!is_dir($lockDir)) {
            @mkdir($lockDir, 0700, true);
        }

        $globalLock = @fopen($lockDir . '/cron.lock', 'c');
        if ($globalLock === false || !flock($globalLock, LOCK_EX | LOCK_NB)) {
            return ['ok' => true, 'summary' => \App\Support\Lang::t('x.a_run_is_already_active_stopped', 'A run is already active – stopped.'), 'lines' => []];
        }

        $timeout = max(10, Config::int('MAILBOX_TIMEOUT', 30));
        $started = time();
        $summary = ['mailboxes' => 0, 'moved' => 0, 'kept' => 0, 'skipped' => 0, 'errors' => 0];

        try {
            $mailboxes = Database::fetchAll('SELECT * FROM `mailboxes` WHERE `enabled` = 1 AND ' . \App\Security\Users::ACTIVE_OWNER_SQL . ' ORDER BY `last_run_at` ASC, `id` ASC');

            Logger::info('log.cron_start', [
                'via' => PHP_SAPI,
                'php' => PHP_VERSION,
                'driver' => \App\Imap\ImapService::effectiveDriverName(),
                'mailboxes' => count($mailboxes),
                'log_level' => Settings::getString('log.level', 'info'),
            ]);

            // Time budget per run (0 = unlimited). Whoever has waited longest comes first;
            // what no longer fits is at the front in the next run.
            $budget = max(0.0, Settings::getFloat('cron.time_budget', self::DEFAULT_TIME_BUDGET));
            $start = microtime(true);
            $deferred = 0;

            foreach ($mailboxes as $index => $mailbox) {
                $mailboxId = (int) $mailbox['id'];

                $remaining = $budget - (microtime(true) - $start);
                if ($budget > 0 && $index > 0 && $remaining <= 0) {
                    $deferred = count($mailboxes) - $index;
                    Logger::info('log.cron_budget', ['deferred' => $deferred, 'budget' => $budget]);
                    break;
                }

                @set_time_limit($timeout + 15);
                @ini_set('max_execution_time', (string) ($timeout + 15));

                try {
                    // Every mailbox gets its share; unused time goes to the following ones.
                    $options = $budget > 0 ? ['deadline' => microtime(true) + max(10.0, $remaining / (count($mailboxes) - $index))] : [];
                    $result = MailboxRunner::run($mailbox, $options);
                    if ($result['status'] === 'busy') {
                        continue;
                    }
                    $summary['mailboxes']++;
                    $summary['moved'] += $result['moved'];
                    $summary['kept'] += $result['kept'];
                    $summary['skipped'] += $result['skipped'];
                    if ($result['status'] === 'error') {
                        $summary['errors']++;
                    }
                    Logger::info('log.mailbox_done', [
                        'mailbox' => $mailboxId,
                        'moved'   => $result['moved'],
                        'marked'  => $result['marked'] ?? 0,
                        'observed' => $result['observed'],
                        'kept'    => $result['kept'],
                        'skipped' => $result['skipped'],
                        'ms'      => $result['ms'],
                        'status'  => $result['status'],
                    ]);
                } catch (\Throwable $e) {
                    $summary['errors']++;
                    Logger::error('log.mailbox_failed', ['error' => $e->getMessage(), 'mailbox' => $mailboxId]);
                }
            }

            // Unlock and deliver emergency access
            try {
                foreach (Recovery::pending() as $request) {
                    $id = (int) $request['id'];
                    $token = Recovery::plainToken($id);
                    if ($token === null) {
                        continue;
                    }
                    $baseUrl = rtrim(Settings::getString('app.base_url', Config::baseUrl()), '/');
                    $link = $baseUrl . '/login.php?emergency=' . $token;
                    $address = Settings::getString('admin.email', '');

                    // Use both ways: email and filing into the own mailbox.
                    $sent = false;
                    if ($address !== '') {
                        $sent = \App\Support\Mailer::send(
                            $address,
                            \App\Support\Lang::t('x.emergency_subject', 'Spam filter: emergency access unlocked'),
                            sprintf(
                                \App\Support\Lang::t('x.emergency_access_to_the_spam_filter_panel_ha', '<p>Emergency access to the spam filter panel has been unlocked.</p><p><a href="%s">Sign in</a></p><p>The link can be used once and expires in 30 minutes.</p>'),
                                htmlspecialchars($link, ENT_QUOTES)
                            ),
                            sprintf(\App\Support\Lang::t('x.emergency_text', 'Emergency access unlocked: %s'), $link),
                            globalSmtpConfig()
                        );
                    }
                    $stored = \App\Security\EmergencyMailbox::deliver(
                        \App\Support\Lang::t('x.emergency_subject', 'Spam filter: emergency access unlocked'),
                        sprintf(\App\Support\Lang::t('x.emergency_text', 'Emergency access unlocked: %s'), $link)
                    );
                    $sent = $sent || $stored;
                    if ($sent) {
                        Recovery::markSent($id);
                        Logger::info('log.emergency_delivered', ['id' => $id]);
                    } else {
                        // Stays open: the next run tries again.
                        Logger::warning('log.emergency_send_failed', ['id' => $id]);
                    }
                }
            } catch (\Throwable $e) {
                Logger::warning('log.emergency_delivery_failed', ['error' => $e->getMessage()]);
            }

            // Write the heartbeat
            @file_put_contents(Config::storage('heartbeat.json'), (string) json_encode([
                'timestamp'   => time(),
                'duration'    => time() - $started,
                'summary'     => $summary,
                'php_version' => PHP_VERSION,
                'php_binary'  => PHP_BINARY,
                'driver'      => \App\Imap\ImapService::effectiveDriverName(),
            ], JSON_UNESCAPED_UNICODE), LOCK_EX);

            $summaryLine = sprintf(
                \App\Support\Lang::t('x.run_finished_d_mailboxes_d_moved_d_kept_d_er', 'Run finished: %d mailboxes, %d moved, %d kept, %d errors (%d s)'),
                $summary['mailboxes'],
                $summary['moved'],
                $summary['kept'],
                $summary['errors'],
                time() - $started
            );
            $lines[] = $summaryLine;
            if ($deferred > 0) {
                $lines[] = sprintf(\App\Support\Lang::t('cron.deferred', '%d mailboxes follow in the next run (time budget used up).'), $deferred);
            }

            Logger::info('log.cron_done', $summary + [
                'seconds' => time() - $started,
                'peak_mb' => (int) round(memory_get_peak_usage(true) / 1048576),
            ]);

            // Separate heartbeat of the main job (for the job overview on the status page)
            WebCron::writeHeartbeat('cron', [
                'timestamp' => time(),
                'ok'        => $summary['errors'] === 0,
                'summary'   => $summaryLine,
            ]);

            return ['ok' => true, 'summary' => $summaryLine, 'lines' => $lines];
        } catch (\Throwable $e) {
            Logger::error('log.cron_failed', ['error' => $e->getMessage()]);
            WebCron::writeHeartbeat('cron', [
                'timestamp' => time(),
                'ok'        => false,
                'summary'   => sprintf(\App\Support\Lang::t('x.error', 'Error: %s'), $e->getMessage()),
            ]);

            return ['ok' => false, 'summary' => sprintf(\App\Support\Lang::t('x.error', 'Error: %s'), $e->getMessage()), 'lines' => $lines];
        } finally {
            if (is_resource($globalLock)) {
                flock($globalLock, LOCK_UN);
                fclose($globalLock);
            }
        }
    }

    private const SA_CHANNEL = 'updates.spamassassin.org';
    private const DEFAULT_SA_VERSION = '4.0.0';

    /**
     * DNS name under which the current rule version of a channel is published:
     * the SpamAssassin version with three digits and reversed (4.0 -> 0.0.4).
     */
    public static function versionHost(string $channel, ?string $saVersion): string
    {
        if ($saVersion === null || $saVersion === '') {
            return $channel;
        }
        $parts = array_slice(array_pad(explode('.', $saVersion), 3, '0'), 0, 3);

        return implode('.', array_reverse($parts)) . '.' . $channel;
    }

    private static function channelVersion(string $channel, ?string $saVersion): string
    {
        // Channels usually keep the version per SpamAssassin version. The entry directly
        // at the channel name may be outdated and only serves as a substitute.
        $hosts = array_unique([self::versionHost($channel, $saVersion ?: self::DEFAULT_SA_VERSION), $channel]);
        foreach ($hosts as $host) {
            foreach (self::txtRecords($host) as $version) {
                if (preg_match('/^\d+$/', $version) === 1) {
                    return $version;
                }
            }
        }

        throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.could_not_determine_the_version_for_s_dns_s', 'Could not determine the version for %s (DNS: %s).'), $channel, implode(', ', $hosts)));
    }

    /** @return array<int,string> */
    private static function txtRecords(string $host): array
    {
        return array_map(
            static fn (array $record): string => trim((string) ($record['txt'] ?? ''), '" '),
            @dns_get_record($host, DNS_TXT) ?: []
        );
    }

    /**
     * Mirrors from MIRRORED.BY, shuffled by weight. Mirrors listed as "http://" are
     * only ever contacted via HTTPS.
     *
     * @return array<int,string>
     */
    public static function parseMirrors(string $list): array
    {
        $ranked = [];
        foreach (preg_split('/\R/', $list) ?: [] as $line) {
            if (preg_match('~^https?://(\S+?)/?(?:\s+weight=(\d+))?\s*$~i', trim($line), $m) === 1) {
                // Higher weight -> further to the front on average.
                $ranked['https://' . $m[1]] = (mt_rand(1, 1000000) / 1000000) ** (1 / max(1, (int) ($m[2] ?? 1)));
            }
        }
        arsort($ranked);

        return array_keys($ranked);
    }

    /**
     * Base addresses of a channel. As with sa-update, the address of the mirror list
     * is in DNS (mirrors.<channel>). Only the SpamAssassin channel strictly needs a
     * list; other channels are also tried directly.
     *
     * @param array<string,mixed> $channelData
     * @return array<int,string>
     */
    private static function mirrors(array $channelData, string $channel): array
    {
        $listUrls = [(string) ($channelData['mirrorlist_url'] ?? '')];
        if ($listUrls[0] === '') {
            $listUrls = preg_replace('~^http://~i', 'https://', self::txtRecords('mirrors.' . $channel)) ?? [];
            $listUrls[] = $channel === self::SA_CHANNEL
                ? 'https://spamassassin.apache.org/updates/MIRRORED.BY'
                : "https://$channel/MIRRORED.BY";
        }

        $mirrors = [];
        foreach (array_unique($listUrls) as $listUrl) {
            $list = self::fetchHttps($listUrl);
            $mirrors = $list === null ? [] : self::parseMirrors($list);
            if ($mirrors !== []) {
                break;
            }
            Logger::debug('log.mirror_list_unusable', ['url' => $listUrl]);
        }

        if ($channel !== self::SA_CHANNEL) {
            $mirrors[] = 'https://' . $channel;
        } elseif ($mirrors === []) {
            throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.mirror_list_cannot_be_retrieved_via_https_s', 'Mirror list cannot be retrieved via HTTPS: %s'), implode(', ', array_unique($listUrls))));
        }

        return array_values(array_unique($mirrors));
    }

    private static function fetchHttps(string $url): ?string
    {
        if (!str_starts_with($url, 'https://')) {
            return null;
        }
        // No redirects: they could lead to HTTP unnoticed.
        $context = stream_context_create(['http' => [
            'follow_location' => 0,
            'timeout'         => 20,
            'header'          => 'User-Agent: SpamAssassin-Update-PHP/1.0',
        ]]);
        $body = @file_get_contents($url, false, $context);
        $status = $http_response_header[0] ?? '';

        return $body !== false && preg_match('~^HTTP/\S+ 200\b~', $status) === 1 ? $body : null;
    }

    /**
     * Downloads the archive from the first usable mirror and checks it.
     *
     * @param array<string,mixed> $channelData
     */
    private static function downloadVerified(array $channelData, string $channel, string $version, string $gpgHome): string
    {
        foreach (self::mirrors($channelData, $channel) as $mirror) {
            $url = $mirror . '/' . $version . '.tar.gz';
            $archive = self::fetchHttps($url);
            $checksum = $archive === null ? null : (self::fetchHttps($url . '.sha512') ?? self::fetchHttps($url . '.sha256'));
            if ($archive === null || $checksum === null) {
                Logger::debug('log.mirror_unusable', ['mirror' => $mirror]);
                continue;
            }
            if (!ArchiveVerifier::checksumMatches($archive, $checksum)) {
                throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.checksum_does_not_match_s', 'Checksum does not match: %s'), $url));
            }

            // "gpg": false in sources.json switches off the signature check for this channel.
            if (($channelData['gpg'] ?? true) === false) {
                Logger::info('log.signature_disabled', ['channel' => $channel]);

                return $archive;
            }
            if (!class_exists('\gnupg')) {
                Logger::warning('log.no_gnupg');

                return $archive;
            }

            // With ext-gnupg the signature is mandatory.
            $keyFile = (string) ($channelData['pubkey_file'] ?? '');
            if ($keyFile === '' && $channel === self::SA_CHANNEL) {
                $keyFile = APP_ROOT . '/resources/sa-update-pubkey.asc';
            }
            if ($keyFile === '' || !is_file($keyFile)) {
                throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.public_key_missing_s', 'Public key is missing: %s'), $keyFile !== '' ? $keyFile : $channel));
            }
            $signature = self::fetchHttps($url . '.asc');
            if ($signature === null) {
                throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.signature_file_missing_s', 'Signature file cannot be retrieved: %s'), $url . '.asc'));
            }
            if (!ArchiveVerifier::signatureValid($archive, $signature, (string) file_get_contents($keyFile), $gpgHome)) {
                throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.signature_verification_failed_s', 'Signature verification failed: %s'), $url));
            }

            return $archive;
        }

        throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.no_https_mirror_for_s_delivers_version_s', 'No HTTPS mirror for %s delivers version %s.'), $channel, $version));
    }

    /** Replaces the .cf files of a channel with those of the verified archive. */
    public static function installRules(string $archivePath, string $stagingDir, string $channelDir): int
    {
        (new \PharData($archivePath))->extractTo($stagingDir, null, true);

        $files = [];
        $iterator = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($stagingDir, \FilesystemIterator::SKIP_DOTS));
        foreach ($iterator as $file) {
            if ($file->isFile() && $file->getExtension() === 'cf') {
                $files[] = $file->getPathname();
            }
        }
        if ($files === []) {
            throw new \RuntimeException(\App\Support\Lang::t('x.the_archive_contains_no_rule_files', 'The archive contains no rule files.'));
        }

        if (!is_dir($channelDir) && !mkdir($channelDir, 0700, true)) {
            throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.rule_directory_cannot_be_created', 'Rule directory cannot be created: %s'), $channelDir));
        }
        foreach (glob($channelDir . '/*.cf') ?: [] as $old) {
            @unlink($old);
        }
        foreach ($files as $file) {
            if (!copy($file, $channelDir . '/' . basename($file))) {
                throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.rule_file_cannot_be_copied', 'Rule file cannot be copied: %s'), basename($file)));
            }
        }

        return count($files);
    }

    private static function removeTree(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($iterator as $entry) {
            $entry->isDir() && !$entry->isLink() ? @rmdir($entry->getPathname()) : @unlink($entry->getPathname());
        }
        @rmdir($dir);
    }

    /** @param array<string,mixed> $channelStatus */
    private static function writeChannelStatus(string $statusFile, array $channelStatus): void
    {
        $data = is_file($statusFile) ? json_decode((string) file_get_contents($statusFile), true) : null;
        $channels = is_array($data['channels'] ?? null) ? $data['channels'] : [];
        $channels = array_values(array_filter($channels, static fn (array $c): bool => ($c['name'] ?? '') !== $channelStatus['name']));
        $channels[] = $channelStatus;
        @file_put_contents($statusFile, json_encode(['channels' => $channels], JSON_PRETTY_PRINT), LOCK_EX);
    }

    /** @return array{ok:bool,summary:string,lines:array<int,string>} */
    private static function runUpdateRules(): array
    {
        Logger::channel('rules');
        $lines = [];

        $lock = self::lock('update-rules');
        if ($lock === null) {
            return ['ok' => true, 'summary' => \App\Support\Lang::t('x.a_rule_update_is_already_running_skipped', 'A rule update is already running – skipped.'), 'lines' => []];
        }

        $rulesBaseDir = Config::storage('sa-rules');
        $tmpDir = Config::storage('sa-tmp');

        try {
            foreach ([$rulesBaseDir, $tmpDir] as $dir) {
                if (!is_dir($dir)) {
                    @mkdir($dir, 0700, true);
                }
            }

            $sourcesFile = $rulesBaseDir . '/sources.json';
            if (!is_file($sourcesFile)) {
                $default = ['channels' => [['name' => self::SA_CHANNEL, 'enabled' => true, 'sa_version' => self::DEFAULT_SA_VERSION]]];
                @file_put_contents($sourcesFile, json_encode($default, JSON_PRETTY_PRINT));
            }
            $sources = json_decode((string) file_get_contents($sourcesFile), true);
            if (!is_array($sources['channels'] ?? null)) {
                throw new \RuntimeException(\App\Support\Lang::t('x.sources_json_is_invalid', 'sources.json is invalid.'));
            }

            $failed = 0;
            foreach ($sources['channels'] as $channelData) {
                if (empty($channelData['enabled'])) {
                    continue;
                }
                $channel = (string) ($channelData['name'] ?? '');
                $version = '0';
                $status = ['name' => $channel, 'installedVersion' => '0', 'onlineVersion' => '0', 'installedRuleCount' => 0, 'onlineRuleCount' => 0];

                try {
                    // The name becomes part of paths and URLs.
                    if (preg_match('/^[a-z0-9]+(?:[.-][a-z0-9]+)+$/i', $channel) !== 1) {
                        throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.invalid_channel_name', 'Invalid channel name: %s'), $channel));
                    }
                    $version = self::channelVersion($channel, isset($channelData['sa_version']) ? (string) $channelData['sa_version'] : null);
                    $archive = self::downloadVerified($channelData, $channel, $version, $tmpDir . '/gnupg');
                    $archivePath = $tmpDir . '/' . $channel . '_' . $version . '.tar.gz';
                    file_put_contents($archivePath, $archive);
                    $count = self::installRules($archivePath, $tmpDir . '/' . $channel, $rulesBaseDir . '/' . $channel);

                    self::writeChannelStatus($rulesBaseDir . '/status.json', array_merge($status, [
                        'installedVersion' => $version, 'onlineVersion' => $version,
                        'installedRuleCount' => $count, 'onlineRuleCount' => $count, 'ok' => true,
                    ]));
                    $lines[] = sprintf(\App\Support\Lang::t('x.s_version_s_installed_d_files', '%s: version %s installed (%d files)'), $channel, $version, $count);
                } catch (\Throwable $e) {
                    $failed++;
                    Logger::error('log.rules_update_failed', ['error' => $e->getMessage(), 'channel' => $channel]);
                    self::writeChannelStatus($rulesBaseDir . '/status.json', array_merge($status, [
                        'onlineVersion' => $version, 'ok' => false, 'error' => $e->getMessage(),
                    ]));
                    $lines[] = sprintf(\App\Support\Lang::t('x.s_error_s', '%s: ERROR: %s'), $channel, $e->getMessage());
                }
            }

            $summary = sprintf(\App\Support\Lang::t('rules_update_summary', 'Rule update finished (%d errors).'), $failed);
            $lines[] = $summary;
            Logger::info('log.rules_update_done', ['summary' => $summary]);
            WebCron::writeHeartbeat('update-rules', ['timestamp' => time(), 'ok' => $failed === 0, 'summary' => $summary]);

            return ['ok' => $failed === 0, 'summary' => $summary, 'lines' => $lines];
        } catch (\Throwable $e) {
            Logger::error('log.rules_update_failed', ['error' => $e->getMessage()]);
            WebCron::writeHeartbeat('update-rules', ['timestamp' => time(), 'ok' => false, 'summary' => sprintf(\App\Support\Lang::t('x.error', 'Error: %s'), $e->getMessage())]);

            return ['ok' => false, 'summary' => sprintf(\App\Support\Lang::t('x.error', 'Error: %s'), $e->getMessage()), 'lines' => $lines];
        } finally {
            self::removeTree($tmpDir);
            self::unlock($lock);
        }
    }

    /** @return array{ok:bool,summary:string,lines:array<int,string>} */
    private static function runUpdateLists(): array
    {
        Logger::channel('lists');
        $lines = [];
        $failed = 0;

        $lock = self::lock('update-lists');
        if ($lock === null) {
            return ['ok' => true, 'summary' => \App\Support\Lang::t('x.a_list_update_is_already_running_skipped', 'A list update is already running – skipped.'), 'lines' => []];
        }

        try {
            $manifest = [];
            foreach (\App\Blacklist\SourceRegistry::all() as $name => $source) {
                $override = Settings::getString('sources.' . $name . '.enabled', '');
                $enabled = $override === '' ? (bool) $source['enabled'] : ($override === '1' || $source['enabled'] === 'true');

                if (!$enabled) {
                    $manifest[$name] = ['entries' => 0, 'at' => time(), 'ok' => null, 'message' => \App\Support\Lang::t('x.disabled', 'disabled')];
                    Logger::info('log.source_skipped', ['source' => $name]);
                    continue;
                }

                $result = \App\Blacklist\SourceLoader::download($name, $source);
                $manifest[$name] = [
                    'entries' => $result['entries'],
                    'at'      => time(),
                    'ok'      => $result['ok'],
                    'message' => $result['message'],
                ];

                if ($result['ok']) {
                    Logger::info('log.list_updated', ['source' => $name, 'entries' => $result['entries']]);
                    $lines[] = sprintf('%-20s %s', $name, $result['message']);
                } else {
                    $failed++;
                    Logger::warning('log.list_update_failed', ['source' => $name, 'error' => $result['message']]);
                    $lines[] = sprintf(\App\Support\Lang::t('x.20s_error_s', '%-20s ERROR: %s'), $name, $result['message']);
                }
            }

            $dir = Config::storage('lists');
            if (!is_dir($dir)) {
                @mkdir($dir, 0700, true);
            }
            @file_put_contents($dir . '/manifest.json', (string) json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), LOCK_EX);

            $summary = sprintf(\App\Support\Lang::t('x.list_update_finished_d_errors', 'List update finished (%d errors).'), $failed);
            $lines[] = $summary;
            WebCron::writeHeartbeat('update-lists', ['timestamp' => time(), 'ok' => $failed === 0, 'summary' => $summary]);

            return ['ok' => $failed === 0, 'summary' => $summary, 'lines' => $lines];
        } catch (\Throwable $e) {
            Logger::error('log.lists_failed', ['error' => $e->getMessage()]);
            WebCron::writeHeartbeat('update-lists', ['timestamp' => time(), 'ok' => false, 'summary' => sprintf(\App\Support\Lang::t('x.error', 'Error: %s'), $e->getMessage())]);

            return ['ok' => false, 'summary' => sprintf(\App\Support\Lang::t('x.error', 'Error: %s'), $e->getMessage()), 'lines' => $lines];
        } finally {
            self::unlock($lock);
        }
    }

    /** @return array{ok:bool,summary:string,lines:array<int,string>} */
    private static function runDailyReport(bool $force): array
    {
        Logger::channel('report');
        $lines = [];

        $lock = self::lock('daily-report');
        if ($lock === null) {
            return ['ok' => true, 'summary' => \App\Support\Lang::t('x.the_daily_report_is_already_running_skipped', 'The daily report is already running – skipped.'), 'lines' => []];
        }

        try {
            $sent = 0;

            try {
                $mailboxes = Database::fetchAll(
                    'SELECT * FROM `mailboxes` WHERE `enabled` = 1 AND `report_enabled` = 1 AND ' . \App\Security\Users::ACTIVE_OWNER_SQL
                );

                foreach ($mailboxes as $mailbox) {
                    $reportHour = (int) ($mailbox['report_hour'] ?? 7);
                    // Due from the configured hour on, once a day. A missed call is made up for at
                    // the next one.
                    $age = $mailbox['last_report_at'] === null ? null : time() - (int) strtotime((string) $mailbox['last_report_at']);
                    if (!$force && !DailyReport::isDue($reportHour, $age, time())) {
                        Logger::debug('log.report_not_due', ['mailbox' => $mailbox['id'] ?? 0, 'target_hour' => $reportHour, 'last_report_seconds_ago' => $age]);
                        continue;
                    }

                    if (!$force && MailboxErrors::paused($mailbox, MailboxErrors::SEND)) {
                        Logger::debug('log.send_paused', ['mailbox' => $mailbox['id'] ?? 0]);
                        continue;
                    }

                    if (DailyReport::send($mailbox)) {
                        $sent++;
                    }
                }
            } catch (\Throwable $e) {
                Logger::error('log.report_failed', ['error' => $e->getMessage()]);
                WebCron::writeHeartbeat('daily-report', ['timestamp' => time(), 'ok' => false, 'summary' => sprintf(\App\Support\Lang::t('x.error', 'Error: %s'), $e->getMessage())]);

                return ['ok' => false, 'summary' => sprintf(\App\Support\Lang::t('x.error', 'Error: %s'), $e->getMessage()), 'lines' => $lines];
            }

            $summary = sprintf(\App\Support\Lang::t('x.report_done_d', 'Daily report finished (%d reports sent).'), $sent);
            $lines[] = $summary;
            WebCron::writeHeartbeat('daily-report', ['timestamp' => time(), 'ok' => true, 'summary' => $summary]);

            return ['ok' => true, 'summary' => $summary, 'lines' => $lines];
        } finally {
            self::unlock($lock);
        }
    }

    /** @return array{ok:bool,summary:string,lines:array<int,string>} */
    private static function runMaintenance(): array
    {
        Logger::channel('maintenance');
        $lines = [];

        $lock = self::lock('maintenance');
        if ($lock === null) {
            return ['ok' => true, 'summary' => \App\Support\Lang::t('x.maintenance_is_already_running_skipped', 'Maintenance is already running – skipped.'), 'lines' => []];
        }

        try {
            $logRetentionDays = Settings::getInt('log_retention_days', 30);
            $dbLogRetentionDays = 90;

            try {
                // 1) Clean up the spam folder
                $mailboxes = Database::fetchAll('SELECT * FROM `mailboxes` WHERE `enabled` = 1 AND ' . \App\Security\Users::ACTIVE_OWNER_SQL);
                foreach ($mailboxes as $mailbox) {
                    if ((string) $mailbox['spam_mode'] === 'observe') {
                        continue; // Observation mode: do not delete or move anything
                    }
                    $retention = (int) ($mailbox['spam_retention_days'] ?? 30);
                    $quarantine = (string) $mailbox['spam_mode'] === 'quarantine' ? (string) ($mailbox['quarantine_folder'] ?? '') : '';
                    if ($retention <= 0 && $quarantine === '') {
                        continue;
                    }

                    if (MailboxErrors::paused($mailbox, MailboxErrors::LOGIN)) {
                        Logger::debug('log.login_paused', ['mailbox' => $mailbox['id']]);
                        continue;
                    }

                    $service = null;
                    try {
                        $service = \App\Imap\ImapService::forMailbox($mailbox);
                        $spamFolder = (string) ($mailbox['spam_folder'] ?? 'INBOX.Spam');
                        // Delete first, then take over the quarantine: this way mails taken over stay in
                        // the spam folder at least until the next run.
                        if ($retention > 0 && $service->folderExists($spamFolder)) {
                            $service->selectFolder($spamFolder);
                            $old = self::uidsOlderThan($service, time() - $retention * 86400);
                            if ($old !== []) {
                                $deleted = $service->delete($old);
                                Logger::info('log.spam_cleaned', ['mailbox' => $mailbox['id'], 'deleted' => $deleted]);
                                $lines[] = sprintf(\App\Support\Lang::t('x.mailbox_d_d_old_mails_removed_from_the_spam', 'Mailbox #%d: %d old mails removed from the spam folder'), (int) $mailbox['id'], $deleted);
                            }
                        }

                        // Quarantine: move older mails into the spam folder
                        if ($quarantine !== '') {
                            $moved = self::releaseQuarantine($service, $quarantine, $spamFolder, (int) ($mailbox['quarantine_days'] ?? 7));
                            if ($moved > 0) {
                                Logger::info('log.quarantine_moved', ['mailbox' => $mailbox['id'], 'count' => $moved]);
                                $lines[] = sprintf(\App\Support\Lang::t('x.mailbox_d_d_mails_moved_from_quarantine_to_t', 'Mailbox #%d: %d mails moved from quarantine to the spam folder'), (int) $mailbox['id'], $moved);
                            }
                        }
                    } catch (\Throwable $e) {
                        Logger::warning('log.mailbox_maintenance_failed', ['error' => $e->getMessage(), 'mailbox' => $mailbox['id']]);
                    } finally {
                        $service?->close();
                    }
                }

                // 2) Remove old log entries
                $removed = Database::execute('DELETE FROM `spam_log` WHERE `created_at` < ?', [date('Y-m-d H:i:s', time() - $dbLogRetentionDays * 86400)]);
                $lines[] = sprintf(\App\Support\Lang::t('x.spam_log_d_entries_removed', 'spam_log: %d entries removed'), $removed);

                // Delete old log files in storage/logs/
                $logDir = Config::storage('logs');
                $deletedLogs = 0;
                if (is_dir($logDir) && $logRetentionDays > 0) {
                    $logCutoff = time() - $logRetentionDays * 86400;
                    foreach (glob($logDir . '/*.log') ?: [] as $logFile) {
                        if (is_file($logFile) && @filemtime($logFile) < $logCutoff) {
                            @unlink($logFile);
                            $deletedLogs++;
                        }
                    }
                }
                if ($deletedLogs > 0) {
                    $lines[] = sprintf(\App\Support\Lang::t('x.d_old_log_files_removed_from_storage_logs', '%d old log files removed from storage/logs/'), $deletedLogs);
                    Logger::info('log.logs_deleted', ['count' => $deletedLogs, 'retention_days' => $logRetentionDays]);
                }

                $lines[] = sprintf(\App\Support\Lang::t('x.login_attempts_d_removed', 'login_attempts: %d removed'), \App\Security\RateLimiter::cleanup());
                $lines[] = sprintf(\App\Support\Lang::t('x.emergency_requests_d_cleaned_up', 'emergency_requests: %d cleaned up'), Recovery::cleanup());
                $lines[] = sprintf(\App\Support\Lang::t('x.release_tokens_d_removed', 'release_tokens: %d removed'), \App\Spam\ReleaseToken::cleanup());

                foreach ($mailboxes as $mailbox) {
                    $backend = \App\Spam\BayesClassifier::resolve((string) $mailbox['bayes_backend'], (int) $mailbox['id']);
                    $backend->rotate();
                }
                $lines[] = \App\Support\Lang::t('x.bayes_generations_rotated', 'Bayes generations rotated');
            } catch (\Throwable $e) {
                Logger::error('log.maintenance_failed', ['error' => $e->getMessage()]);
                WebCron::writeHeartbeat('maintenance', ['timestamp' => time(), 'ok' => false, 'summary' => sprintf(\App\Support\Lang::t('x.error', 'Error: %s'), $e->getMessage())]);

                return ['ok' => false, 'summary' => sprintf(\App\Support\Lang::t('x.error', 'Error: %s'), $e->getMessage()), 'lines' => $lines];
            }

            $summary = \App\Support\Lang::t('x.maintenance_done', 'Maintenance finished.');
            $lines[] = $summary;
            WebCron::writeHeartbeat('maintenance', ['timestamp' => time(), 'ok' => true, 'summary' => $summary]);

            return ['ok' => true, 'summary' => $summary, 'lines' => $lines];
        } finally {
            self::unlock($lock);
        }
    }

    /**
     * UIDs in the selected folder that arrived before the cut-off date.
     *
     * What counts is the server's receipt date (INTERNALDATE), not the Date header,
     * which the sender can choose freely. Without a date nothing is touched.
     *
     * @return array<int,int>
     */
    public static function uidsOlderThan(\App\Imap\ImapService $service, int $cutoff): array
    {
        $old = [];
        foreach ($service->searchUids('ALL', 0) as $uid) {
            $received = $service->fetchInternalDate($uid);
            if ($received !== null && $received < $cutoff) {
                $old[] = $uid;
            }
        }

        return $old;
    }

    /** Moves expired quarantine mails into the spam folder. */
    public static function releaseQuarantine(\App\Imap\ImapService $service, string $quarantine, string $spamFolder, int $days): int
    {
        if (strcasecmp($quarantine, $spamFolder) === 0 || !$service->folderExists($quarantine)) {
            return 0;
        }
        $service->ensureFolder($spamFolder);
        $service->selectFolder($quarantine);

        $moved = 0;
        foreach (self::uidsOlderThan($service, time() - $days * 86400) as $uid) {
            if ($service->move($uid, $spamFolder)) {
                $moved++;
            }
        }

        return $moved;
    }

    /** @return resource|null */
    private static function lock(string $job)
    {
        $lockDir = Config::storage('locks');
        if (!is_dir($lockDir)) {
            @mkdir($lockDir, 0700, true);
        }
        $handle = @fopen($lockDir . '/job_' . $job . '.lock', 'c');
        if ($handle === false || !flock($handle, LOCK_EX | LOCK_NB)) {
            if (is_resource($handle)) {
                fclose($handle);
            }

            return null;
        }

        return $handle;
    }

    /** @param resource $handle */
    private static function unlock($handle): void
    {
        flock($handle, LOCK_UN);
        fclose($handle);
    }
}

/**
 * Global SMTP default (overridden by mailboxes).
 *
 * @return array<string,mixed>
 */
function globalSmtpConfig(): array
{
    return DailyReport::smtpConfig([]);
}
