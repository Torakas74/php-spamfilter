<?php

declare(strict_types=1);

namespace App\Spam;

use App\Support\OwnMail;
use App\Config\Config;
use App\Config\Database;
use App\Config\Settings;
use App\Imap\ImapService;
use App\Imap\NormalizedMessage;
use App\Support\Logger;
use App\Support\MailboxErrors;

/**
 * Processes a single mailbox: connect, fetch new messages, rate, move, log.
 *
 * This class is used by the cron job AND by the "Run now" button – so there is
 * only one implementation of the processing logic.
 */
final class MailboxRunner
{
    private const MAX_ATTEMPTS = 3;

    /**
     * @param array<string,mixed> $mailbox
     * @param array<string,mixed> $options
     * @return array{status:string,moved:int,marked:int,observed:int,kept:int,skipped:int,error:string,ms:int}
     */
    public static function run(array $mailbox, array $options = []): array
    {
        $mailboxId = (int) ($mailbox['id'] ?? 0);
        // A mailbox is never processed twice at the same time, whether by cron job or
        // "Run now". The lock is released with the process, also on abort.
        $lockDir = Config::storage('locks');
        if (!is_dir($lockDir)) {
            @mkdir($lockDir, 0700, true);
        }
        $lock = @fopen($lockDir . '/mb_' . $mailboxId . '.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            Logger::info($lock === false ? 'log.lock_failed' : 'log.mailbox_busy', ['mailbox' => $mailboxId]);
            if ($lock !== false) {
                fclose($lock);
            }

            return ['status' => $lock === false ? 'error' : 'busy', 'moved' => 0, 'marked' => 0, 'kept' => 0, 'observed' => 0, 'skipped' => 0, 'error' => $lock === false ? 'lock' : '', 'ms' => 0];
        }

        try {
            // The state may have changed since the caller read it.
            $mailbox = Database::fetchOne('SELECT * FROM `mailboxes` WHERE `id` = ?', [$mailboxId]) ?? $mailbox;

            // "Run now" ($options['manual']) may try again, the cron job may not.
            if (empty($options['manual']) && MailboxErrors::paused($mailbox, MailboxErrors::LOGIN)) {
                Logger::debug('log.login_paused', ['mailbox' => $mailboxId]);

                return ['status' => 'paused', 'moved' => 0, 'marked' => 0, 'kept' => 0, 'observed' => 0, 'skipped' => 0, 'error' => '', 'ms' => 0];
            }

            // The owner's language and settings apply.
            return \App\Config\UserSettings::runAs((int) ($mailbox['user_id'] ?? 0), static fn (): array => self::runAsOwner($mailbox, $options));
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private static function runAsOwner(array $mailbox, array $options = []): array
    {
        $started = microtime(true);
        $result = [
            'status'  => 'ok',
            'moved'   => 0,
            'marked'  => 0,
            'kept'    => 0,
            'observed' => 0, // Observation mode: would have been sorted out
            'skipped' => 0,
            'error'   => '',
            'ms'      => 0,
        ];

        $mailboxId = (int) ($mailbox['id'] ?? 0);
        $service = null;
        // Run and mailbox appear in every line, also in those of the subclasses.
        $outer = Logger::context([]);
        Logger::context(['run' => $outer['run'] ?? Logger::newRunId(), 'mailbox' => $mailboxId]);
        $mailContext = Logger::context([]);

        try {
            $connectStart = microtime(true);
            $service = ImapService::forMailbox($mailbox);
            $connectMs = Logger::ms($connectStart);

            $spamFolder = (string) ($mailbox['spam_folder'] ?? 'INBOX.Spam');
            $inboxFolder = (string) ($mailbox['inbox_folder'] ?? 'INBOX');
            $mode = (string) ($mailbox['spam_mode'] ?? 'spam');
            $prefix = (string) ($mailbox['spam_prefix'] ?? '[SPAM] ');
            $quarantineMode = $mode === 'quarantine';
            $quarantineFolder = (string) ($mailbox['quarantine_folder'] ?? '');
            $targetFolder = $quarantineMode && $quarantineFolder !== '' ? $quarantineFolder : $spamFolder;

            // End of learning mode: back to normal mode
            $learningUntil = $mailbox['learning_until'] ?? null;
            if ($mode === 'mark' && $learningUntil !== null && $learningUntil !== '') {
                if (strtotime((string) $learningUntil) !== false && strtotime((string) $learningUntil) < time()) {
                    Database::execute(
                        'UPDATE `mailboxes` SET `spam_mode` = \'spam\', `learning_until` = NULL WHERE `id` = ?',
                        [$mailboxId]
                    );
                    $mode = 'spam';
                    $quarantineMode = false;
                    $targetFolder = $spamFolder;
                    $mailbox['spam_mode'] = 'spam';
                    Logger::info('log.learning_ended', ['mailbox' => $mailboxId]);
                } else {
                    Logger::debug('log.learning_active', ['mailbox' => $mailboxId, 'until' => $learningUntil]);
                }
            }

            Logger::debug('log.run_config', [
                'mode' => $mode,
                'threshold' => (float) ($mailbox['threshold'] ?? 0.8),
                'inbox' => $inboxFolder,
                'target' => $targetFolder,
                'driver' => ImapService::effectiveDriverName(),
                'connect_ms' => $connectMs,
                'bayes' => (int) ($mailbox['use_bayes'] ?? 1) === 1 ? (string) ($mailbox['bayes_backend'] ?? '') : 'off',
                'heuristics' => (int) ($mailbox['use_heuristics'] ?? 1) === 1,
                'blacklists' => (int) ($mailbox['use_blacklists'] ?? 1) === 1,
                'sa' => (int) ($mailbox['sa_enabled'] ?? Settings::getInt('sa.enabled', 0)) === 1,
                'dnsbl' => Settings::getBool('use_dnsbl', true) && (int) ($mailbox['use_dnsbl'] ?? 1) === 1,
                'auto_learn' => (int) ($mailbox['auto_learn_spam'] ?? 0) === 1,
            ]);

            // Observation mode: rate and log, nothing else – the mailbox stays unchanged,
            // no folders are created either.
            $observe = $mode === 'observe';
            if (!$observe) {
                $service->ensureFolder($spamFolder);
            }
            if ($mode === 'quarantine' && $quarantineFolder !== '') {
                $service->ensureFolder($quarantineFolder);
            }

            $service->selectFolder($inboxFolder);

            $lastUid = (int) ($mailbox['last_uid'] ?? 0);

            // If the server has reassigned the UIDs, the remembered mark is worthless.
            $validity = $service->uidValidity();
            $known = (int) ($mailbox['uid_validity'] ?? 0);
            if ($validity !== null && $validity !== $known) {
                if ($known !== 0) {
                    Logger::warning('log.uidvalidity', ['old' => $known, 'new' => $validity]);
                    $lastUid = 0;
                }
                Database::execute('UPDATE `mailboxes` SET `uid_validity` = ?, `last_uid` = ? WHERE `id` = ?', [$validity, $lastUid, $mailboxId]);
            }
            $limit = (int) ($options['limit'] ?? Settings::getInt('max_mails_per_run', 500));
            Logger::debug('log.fetch_new', ['last_uid' => $lastUid, 'limit' => $limit, 'uid_validity' => $validity]);
            // Very first run: only the newest messages, the archive stays untouched.
            // After that without gaps from the last UID on, oldest first.
            $uids = $lastUid > 0
                ? $service->uidsSince($lastUid, $limit)
                : array_slice($service->uidsSince(0, PHP_INT_MAX), -max(1, $limit));
            Logger::debug('log.found', ['count' => count($uids), 'uids' => array_values($uids)]);

            $processor = new SpamProcessor($mailbox);
            $threshold = (float) ($mailbox['threshold'] ?? 0.8);
            $autoLearn = (int) ($mailbox['auto_learn_spam'] ?? 0) === 1;
            // In learning mode learning always happens – otherwise learning mode would
            // collect no training data at all.
            $learnSpam = !$observe && ($autoLearn || $mode === 'mark');
            $newLastUid = $lastUid;
            $blocked = false;

            // The mark only advances without gaps: after a failed message it stays put.
            // It is saved immediately, so that an abort (time limit) does not repeat
            // everything.
            $advance = static function (int $uid) use (&$newLastUid, &$blocked, $mailboxId): void {
                if (!$blocked && $uid > $newLastUid) {
                    $newLastUid = $uid;
                    Database::execute('UPDATE `mailboxes` SET `last_uid` = ? WHERE `id` = ?', [$uid, $mailboxId]);
                }
            };

            // Time share in the cron job: at least one message, the rest follows in the next
            // run. The mark is saved after every message.
            $deadline = $options['deadline'] ?? null;
            foreach ($uids as $index => $uid) {
                Logger::restore($mailContext);
                if ($deadline !== null && $index > 0 && microtime(true) >= $deadline) {
                    Logger::info('log.mailbox_deferred', ['left' => count($uids) - $index]);
                    break;
                }
                Logger::context(['uid' => $uid]);
                try {
                    $mailStart = microtime(true);
                    $message = $service->fetch($uid, (int) Settings::getInt('mail_max_bytes', 100000), true);
                    Logger::debug('log.mail_fetched', [
                        'from' => $message->fromAddress,
                        'subject' => mb_substr($message->subject, 0, 120),
                        'message_id' => (string) ($message->headers['message-id'] ?? ''),
                        'size' => $message->size,
                        'return_path' => $message->returnPathDomain,
                        'reply_to' => $message->replyToDomain,
                        'sender_ip' => $message->senderIp(),
                        'received_spf' => $message->receivedSpf,
                        'auth_results' => $message->authResults,
                        'link_domains' => array_values($message->linkDomains),
                        'attachments' => $message->attachmentCount,
                        'fetch_ms' => Logger::ms($mailStart),
                    ]);

                    if (self::isSystemMail($message)) {
                        Logger::info('log.mail_skipped', ['why' => 'own_signed_mail']);
                        $result['skipped']++;
                        self::logAction($mailboxId, $uid, $message, 'skipped', 0.0, 0, \App\Support\Lang::t('x.system_mail', 'System mail (report/emergency)'), [], 'local', 'none');
                        $advance($uid);
                        continue;
                    }

                    // Released by the user or appended again by ourselves: do not rate again. The
                    // marker header alone is not enough, any sender can set it.
                    $key = MailKey::of($message);
                    if (self::hasHistory($mailboxId, $key, ['released'])
                        || (isset($message->headers['x-spamfilter-marked'])
                            && self::hasHistory($mailboxId, $key, ['marked', 'trial', 'manual']))) {
                        Logger::info('log.mail_skipped', ['why' => 'released_or_marked_before']);
                        $result['skipped']++;
                        $advance($uid);
                        continue;
                    }

                    $scoreStart = microtime(true);
                    $decision = $processor->score($message);
                    Logger::debug('log.classified', [
                        'is_spam' => $decision->isSpam($threshold),
                        'probability' => $decision->probability,
                        'threshold' => $threshold,
                        'points' => $decision->points,
                        'score_ms' => Logger::ms($scoreStart),
                    ]);
                    $action = 'kept';

                    if ($decision->isSpam($threshold)) {
                        $actionType = $decision->blacklisted ? $decision->ruleAction : 'move';
                        if ($actionType !== 'delete' && $actionType !== 'trial') {
                            $actionType = $mode === 'mark' ? 'mark' : 'move';
                        }

                        if ($observe) {
                            $action = 'observed';
                            $result['observed']++;
                            Logger::info('log.mail_observed', [
                                'would' => $actionType === 'mark' ? 'move' : $actionType,
                                'probability' => $decision->probability,
                            ]);
                        } elseif ($actionType === 'delete') {
                            // Delete directly
                            $deleted = $service->delete([$uid]);
                            if ($deleted) {
                                $action = 'deleted';
                                $result['moved']++;
                                Logger::info('log.deleted_by_rule', [
                                    'mailbox' => $mailboxId,
                                    'uid' => $uid,
                                    'regel' => $decision->rulePattern
                                ]);
                            } else {
                                $action = 'error';
                                $result['status'] = 'warn';
                                Logger::error('log.delete_failed', [
                                    'mailbox' => $mailboxId,
                                    'uid' => $uid
                                ]);
                            }
                        } elseif ($actionType === 'trial') {
                            // Trial run: mark with prefix
                            $marked = self::markInPlace($service, $inboxFolder, $uid, $message, \App\Support\Lang::t('x.deleted', '[deleted] '), $decision->probability);
                            if ($marked['ok']) {
                                $action = 'trial';
                                $result['marked']++;
                                Logger::info('log.trial_marked', [
                                    'mailbox' => $mailboxId,
                                    'uid' => $uid,
                                    'regel' => $decision->rulePattern
                                ]);
                            } else {
                                $action = 'error';
                                $result['status'] = 'warn';
                                Logger::error('log.trial_mark_failed', [
                                    'mailbox' => $mailboxId,
                                    'uid' => $uid
                                ]);
                            }
                        } elseif ($mode === 'mark') {
                            // Learning mode: only mark in the subject
                            $marked = self::markInPlace($service, $inboxFolder, $uid, $message, $prefix, $decision->probability);
                            if ($marked['ok']) {
                                $action = 'marked';
                                $result['marked']++;
                                $result['moved']++;
                                Logger::info('log.mail_marked', ['new_uid' => $marked['uid'], 'probability' => $decision->probability]);
                                if ($learnSpam) {
                                    Training::learn($processor, $mailboxId, $message, true);
                                }
                            } else {
                                $action = 'error';
                                $result['status'] = 'warn';
                                Logger::error('log.learn_mark_failed', [
                                    'mailbox' => $mailboxId,
                                    'uid'     => $uid
                                ]);
                            }
                        } else {
                            // Default: move
                            $moved = $service->move($uid, $targetFolder);
                            if ($moved) {
                                $action = 'moved';
                                $result['moved']++;
                                Logger::info('log.mail_moved', ['target' => $targetFolder, 'probability' => $decision->probability]);
                                if ($learnSpam) {
                                    Training::learn($processor, $mailboxId, $message, true);
                                }
                            } else {
                                $action = 'error';
                                $result['status'] = 'warn';
                                Logger::error('log.move_failed', [
                                    'mailbox' => $mailboxId,
                                    'uid'     => $uid,
                                    'target'  => $targetFolder
                                ]);
                            }
                        }
                    } else {
                        $result['kept']++;
                    }

                    self::logAction(
                        $mailboxId,
                        $uid,
                        $message,
                        $action,
                        $decision->probability,
                        $decision->points,
                        $decision->summary(),
                        $decision->flags,
                        ($decision->apiResult !== 'none' ? 'live' : 'local'),
                        $decision->apiResult,
                        $decision->breakdown
                    );

                    // After three failed attempts the message is given up, so that it does not block
                    // the mailbox for good.
                    if ($action === 'error' && self::errorCount($mailboxId, $uid) < self::MAX_ATTEMPTS) {
                        $blocked = true;
                    }
                    Logger::debug('log.mail_done', ['action' => $action, 'learned' => $learnSpam && in_array($action, ['moved', 'marked'], true), 'total_ms' => Logger::ms($mailStart)]);
                    $advance($uid);
                } catch (\Throwable $e) {
                    $result['status'] = 'warn';
                    Logger::warning('log.process_failed', [
                        'mailbox' => $mailboxId,
                        'uid'     => $uid,
                        'error'   => $e->getMessage(),
                        'at'      => basename($e->getFile()) . ':' . $e->getLine(),
                    ]);
                    Database::execute(
                        'INSERT INTO `spam_log` (`mailbox_id`, `uid`, `action`, `reason`) VALUES (?, ?, \'error\', ?)',
                        [$mailboxId, $uid, mb_substr($e->getMessage(), 0, 300)]
                    );
                    if (self::errorCount($mailboxId, $uid) < self::MAX_ATTEMPTS) {
                        $blocked = true;
                    }
                    $advance($uid);
                }
            }

            Logger::restore($mailContext);
            Logger::debug('log.run_result', [
                'moved' => $result['moved'], 'marked' => $result['marked'], 'kept' => $result['kept'], 'observed' => $result['observed'],
                'skipped' => $result['skipped'], 'last_uid' => $newLastUid, 'blocked' => $blocked,
                'ms' => Logger::ms($started),
            ]);

            if ($newLastUid > $lastUid) {
                Database::execute(
                    'UPDATE `mailboxes` SET `last_uid` = ?, `last_run_at` = NOW(), `last_run_status` = ?, '
                    . '`last_moved_count` = ?, `last_run_ms` = ?, `last_error` = NULL WHERE `id` = ?',
                    [$newLastUid, $result['status'], $result['moved'], (int) ((microtime(true) - $started) * 1000), $mailboxId]
                );
            } else {
                Database::execute(
                    'UPDATE `mailboxes` SET `last_run_at` = NOW(), `last_run_status` = ?, `last_run_ms` = ? WHERE `id` = ?',
                    [$result['status'], (int) ((microtime(true) - $started) * 1000), $mailboxId]
                );
            }
        } catch (\Throwable $e) {
            $result['status'] = 'error';
            $result['error'] = $e->getMessage();

            Database::execute(
                'UPDATE `mailboxes` SET `last_run_at` = NOW(), `last_run_status` = \'error\', `last_error` = ? WHERE `id` = ?',
                [substr($e->getMessage(), 0, 500), $mailboxId]
            );
            Logger::error('log.mailbox_failed', [
                'error'   => $e->getMessage(),
                'at'      => basename($e->getFile()) . ':' . $e->getLine(),
            ]);
        } finally {
            $service?->close();
            Logger::restore($outer);
        }

        $result['ms'] = (int) ((microtime(true) - $started) * 1000);

        return $result;
    }

    /**
     * Learning mode: sets the subject prefix without moving the message.
     *
     * The rewriting itself is done by InPlaceMarker – the buttons of the interface
     * use the same logic.
     *
     * @return array{ok:bool,uid:int}
     */
    private static function markInPlace(
        ImapService $service,
        string $inboxFolder,
        int $uid,
        NormalizedMessage $message,
        string $prefix,
        float $score
    ): array {
        $result = InPlaceMarker::mark($service, $inboxFolder, $uid, $prefix, $score);

        if (!$result['ok']) {
            Logger::warning('log.learning_mark_failed', ['error' => $result['message'], 'uid' => $uid]);

            return ['ok' => false, 'uid' => $uid];
        }

        return ['ok' => true, 'uid' => (int) $result['uid']];
    }

    /**
     * Report and emergency mails must not be rated. Only the signed marker counts;
     * subject or header name can be imitated.
     */
    public static function isSystemMail(NormalizedMessage $message): bool
    {
        return OwnMail::verify($message->headers);
    }

    /**
     * @param array<int,string> $actions
     */
    private static function hasHistory(int $mailboxId, string $key, array $actions): bool
    {
        $marks = implode(',', array_fill(0, count($actions), '?'));

        return (int) Database::fetchValue(
            'SELECT COUNT(*) FROM `spam_log` WHERE `mailbox_id` = ? AND `mail_key` = ? AND `action` IN (' . $marks . ')',
            array_merge([$mailboxId, $key], $actions)
        ) > 0;
    }

    private static function errorCount(int $mailboxId, int $uid): int
    {
        return (int) Database::fetchValue(
            'SELECT COUNT(*) FROM `spam_log` WHERE `mailbox_id` = ? AND `uid` = ? AND `action` = \'error\'',
            [$mailboxId, $uid]
        );
    }

    /**
     * @param array<int,string> $flags
     */
    public static function logAction(
        int $mailboxId,
        int $uid,
        NormalizedMessage $message,
        string $action,
        float $probability,
        int $points,
        string $reason,
        array $flags = [],
        string $sourceType = 'local',
        string $apiResult = 'none',
        array $breakdown = []
    ): void {
        Database::execute(
            'INSERT INTO `spam_log` (`mailbox_id`, `uid`, `subject`, `from_addr`, `score`, `points`, `detail`, `action`, `sent_at`, `reason`, `message`, `source_type`, `api_result`, `mail_key`) '
            . 'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $mailboxId,
                $uid,
                mb_substr($message->subject, 0, 120),
                mb_substr($message->fromAddress, 0, 190),
                $probability,
                $points,
                json_encode(['flags' => $flags] + $breakdown, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE),
                $action,
                $message->sentAt !== null ? date('Y-m-d H:i:s', $message->sentAt) : null,
                mb_substr($reason, 0, 300),
                null,
                $sourceType,
                $apiResult,
                MailKey::of($message),
            ]
        );
    }
}
