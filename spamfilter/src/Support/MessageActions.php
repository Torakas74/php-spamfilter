<?php

declare(strict_types=1);

namespace App\Support;

use App\Config\Database;
use App\Imap\ImapService;
use App\Spam\BayesClassifier;
use App\Spam\InPlaceMarker;
use App\Spam\MailboxRunner;
use App\Spam\SpamProcessor;

/**
 * Single actions on messages (from the interface).
 *
 * Every action is learned into the model immediately – that is the most
 * important feedback loop of the system. Learning always happens, even if moving
 * or renaming fails: the user's correction shall not get lost.
 *
 * The mode of the mailbox is respected:
 *   spam       -> move into the spam folder
 *   quarantine -> move into the quarantine folder
 *   mark       -> only add the prefix to the subject, the message stays in the
 *                 current folder
 */
final class MessageActions
{
    /**
     * Decides what happens to a message marked as spam.
     *
     *   mark       -> only rewrite the subject (learning mode)
     *   quarantine -> move into the quarantine folder
     *   spam       -> move into the spam folder
     *
     * @return array{action:string,folder:string}
     */
    public static function plan(string $mode, string $spamFolder, string $quarantineFolder): array
    {
        if ($mode === 'mark') {
            return ['action' => 'mark', 'folder' => ''];
        }

        if ($mode === 'quarantine' && trim($quarantineFolder) !== '') {
            return ['action' => 'move', 'folder' => $quarantineFolder];
        }

        return ['action' => 'move', 'folder' => $spamFolder];
    }

    /**
     * @param array<string,mixed> $mailbox
     * @param string               $targetFolder target folder for the action "move"
     * @param string               $sourceFolder folder in which the message lies
     * @return array{ok:bool,message:string}
     */
    public static function apply(
        string $action,
        array $mailbox,
        int $uid,
        string $targetFolder = '',
        string $sourceFolder = ''
    ): array {
        $mailboxId = (int) ($mailbox['id'] ?? 0);
        $service = null;

        try {
            $service = ImapService::forMailbox($mailbox);

            $inboxFolder = (string) ($mailbox['inbox_folder'] ?? 'INBOX');
            $spamFolder = (string) ($mailbox['spam_folder'] ?? 'INBOX.Spam');
            $quarantineFolder = (string) ($mailbox['quarantine_folder'] ?? '');
            $mode = (string) ($mailbox['spam_mode'] ?? 'spam');
            $prefix = (string) ($mailbox['spam_prefix'] ?? '[SPAM] ');

            // A UID is only valid in the folder in which it was determined.
            $folder = trim($sourceFolder);
            if ($folder === '') {
                $folder = $inboxFolder;
            }

            $service->selectFolder($folder);
            $message = $service->fetch($uid);

            switch ($action) {
                case 'mark_spam':
                    return self::markSpam(
                        $service,
                        $mailbox,
                        $message,
                        $uid,
                        $folder,
                        $mode,
                        $prefix,
                        $inboxFolder,
                        $spamFolder,
                        $quarantineFolder
                    );

                case 'mark_ham':
                    return self::markHam($service, $mailbox, $message, $uid, $folder, $mode, $prefix, $inboxFolder);

                case 'move':
                    if ($targetFolder === '') {
                        return ['ok' => false, 'message' => \App\Support\Lang::t('x.no_target_folder_given', 'No target folder given.')];
                    }
                    if (!$service->move($uid, $targetFolder)) {
                        return ['ok' => false, 'message' => \App\Support\Lang::t('x.the_message_could_not_be_moved', 'The message could not be moved.')];
                    }
                    Audit::log('message.move', 'mailbox', (string) $mailboxId, ['uid' => $uid, 'target' => $targetFolder]);
                    if (strcasecmp($targetFolder, $inboxFolder) === 0) {
                        self::remember($mailboxId, $uid, $message, 'released');
                    }

                    return ['ok' => true, 'message' => sprintf(\App\Support\Lang::t('x.message_moved_to_s', 'Message moved to “%s”.'), $targetFolder)];

                case 'delete':
                    $deleted = $service->delete([$uid]);
                    Audit::log('message.delete', 'mailbox', (string) $mailboxId, ['uid' => $uid]);

                    return ['ok' => $deleted > 0, 'message' => $deleted > 0 ? \App\Support\Lang::t('x.message_deleted', 'Message deleted.') : \App\Support\Lang::t('x.deleting_failed', 'Deleting failed.')];

                default:
                    return ['ok' => false, 'message' => \App\Support\Lang::t('x.unknown_action', 'Unknown action.')];
            }
        } catch (\Throwable $e) {
            Logger::warning('log.action_failed', ['error' => $e->getMessage(), 'action' => $action, 'uid' => $uid]);

            return ['ok' => false, 'message' => sprintf(\App\Support\Lang::t('x.error', 'Error: %s'), $e->getMessage())];
        } finally {
            $service?->close();
        }
    }

    /**
     * Mark a message as spam.
     *
     * @param array<string,mixed> $mailbox
     * @return array{ok:bool,message:string}
     */
    private static function markSpam(
        ImapService $service,
        array $mailbox,
        \App\Imap\NormalizedMessage $message,
        int $uid,
        string $folder,
        string $mode,
        string $prefix,
        string $inboxFolder,
        string $spamFolder,
        string $quarantineFolder
    ): array {
        $mailboxId = (int) ($mailbox['id'] ?? 0);

        // Learn first: the correction is more important than the moving.
        $learn = self::learn($mailbox, $message, true);
        self::logTraining($mailboxId, $uid, 'spam');
        Audit::log('message.mark_spam', 'mailbox', (string) $mailboxId, ['uid' => $uid, 'folder' => $folder]);
        Logger::info('log.marked_spam', ['mailbox' => $mailboxId, 'uid' => $uid, 'folder' => $folder]);

        $learnedText = $learn['ok']
            ? \App\Support\Lang::t('action.learned', 'The message was learned.')
            : sprintf(\App\Support\Lang::t('action.not_learned', 'Learning not possible: %s'), $learn['reason']);
        $plan = self::plan($mode, $spamFolder, $quarantineFolder);

        if ($plan['action'] === 'mark') {
            // Learning mode: only rewrite the subject, the message stays where it is.
            $result = InPlaceMarker::mark($service, $folder, $uid, $prefix);
            if ($result['ok']) {
                self::remember($mailboxId, $uid, $message, 'manual');
            }

            return [
                'ok'      => $result['ok'],
                'message' => $result['ok']
                    ? sprintf(\App\Support\Lang::t('action.spam_prefixed', 'Marked as spam (prefix “%s” in the subject).'), trim($prefix)) . ' ' . $learnedText
                    : sprintf(\App\Support\Lang::t('action.spam_subject_failed', 'Marked as spam, but the subject could not be changed: %s'), $result['message']) . ' ' . $learnedText,
            ];
        }

        $destination = $plan['folder'];

        if (!$service->move($uid, $destination)) {
            return [
                'ok'      => false,
                'message' => sprintf(\App\Support\Lang::t('action.spam_move_failed', 'Marked as spam, but the message could not be moved to “%s”. Please check the target folder in the mailbox settings.'), $destination) . ' ' . $learnedText,
            ];
        }

        return [
            'ok'      => true,
            'message' => sprintf(\App\Support\Lang::t('action.spam_moved', 'Marked as spam, moved to “%s”.'), $destination) . ' ' . $learnedText,
        ];
    }

    /**
     * Mark a message as ham.
     *
     * @param array<string,mixed> $mailbox
     * @return array{ok:bool,message:string}
     */
    private static function markHam(
        ImapService $service,
        array $mailbox,
        \App\Imap\NormalizedMessage $message,
        int $uid,
        string $folder,
        string $mode,
        string $prefix,
        string $inboxFolder
    ): array {
        $mailboxId = (int) ($mailbox['id'] ?? 0);

        $learn = self::learn($mailbox, $message, false);
        self::logTraining($mailboxId, $uid, 'ham');
        Audit::log('message.mark_ham', 'mailbox', (string) $mailboxId, ['uid' => $uid, 'folder' => $folder]);
        Logger::info('log.marked_ham', ['mailbox' => $mailboxId, 'uid' => $uid, 'folder' => $folder]);

        $learnedText = $learn['ok']
            ? \App\Support\Lang::t('action.learned', 'The message was learned.')
            : sprintf(\App\Support\Lang::t('action.not_learned', 'Learning not possible: %s'), $learn['reason']);
        // In learning mode only the prefix is removed, otherwise the mail goes back to the inbox.
        $plan = self::plan($mode, $inboxFolder, '');

        if ($plan['action'] === 'mark') {
            $result = InPlaceMarker::unmark($service, $folder, $uid, $prefix);
            // The correction applies even if renaming fails.
            self::remember($mailboxId, $uid, $message, 'released');

            return [
                'ok'      => $result['ok'],
                'message' => $result['ok']
                    ? \App\Support\Lang::t('action.ham_prefix_removed', 'Marked as ham, the prefix was removed.') . ' ' . $learnedText
                    : sprintf(\App\Support\Lang::t('action.ham_prefix_failed', 'Marked as ham, but the prefix could not be removed: %s'), $result['message']) . ' ' . $learnedText,
            ];
        }

        if (strcasecmp($folder, $inboxFolder) !== 0 && !$service->move($uid, $inboxFolder)) {
            return [
                'ok'      => false,
                'message' => \App\Support\Lang::t('action.ham_move_failed', 'Marked as ham, but the message could not be moved back to the inbox.') . ' ' . $learnedText,
            ];
        }

        self::remember($mailboxId, $uid, $message, 'released');

        return [
            'ok'      => true,
            'message' => \App\Support\Lang::t('action.ham', 'Marked as ham.') . ' ' . $learnedText,
        ];
    }

    /**
     * Learns the correction into the model.
     *
     * @param array<string,mixed> $mailbox
     * @return array{ok:bool,reason:string}
     */
    private static function learn(array $mailbox, \App\Imap\NormalizedMessage $message, bool $spam): array
    {
        $text = trim($message->subject . "\n" . $message->text);
        if ($text === '') {
            return ['ok' => false, 'reason' => \App\Support\Lang::t('x.the_message_contains_no_readable_text', 'The message contains no readable text.')];
        }

        $processor = new SpamProcessor($mailbox);

        try {
            if (\App\Spam\Training::learn($processor, (int) ($mailbox['id'] ?? 0), $message, $spam)) {
                return ['ok' => true, 'reason' => ''];
            }

            return ['ok' => false, 'reason' => \App\Support\Lang::t('x.no_bayes_backend_available', 'no Bayes backend available')];
        } catch (\Throwable $e) {
            Logger::warning('log.learn_failed', ['error' => $e->getMessage(), 'mailbox' => (int) ($mailbox['id'] ?? 0)]);

            return ['ok' => false, 'reason' => $e->getMessage()];
        }
    }

    /**
     * Records a decision of the user, so that the next run does not overrule it
     * (the message gets a new UID in the target folder).
     */
    private static function remember(int $mailboxId, int $uid, \App\Imap\NormalizedMessage $message, string $action): void
    {
        try {
            MailboxRunner::logAction($mailboxId, $uid, $message, $action, 0.0, 0, \App\Support\Lang::t('x.manual_action', 'Manual action'));
        } catch (\Throwable $e) {
            Logger::warning('log.action_log_failed', ['error' => $e->getMessage()]);
        }
    }

    private static function logTraining(int $mailboxId, int $uid, string $label): void
    {
        try {
            Database::execute(
                'INSERT INTO `training_log` (`mailbox_id`, `uid`, `label`) VALUES (?, ?, ?)',
                [$mailboxId, $uid, $label]
            );
        } catch (\Throwable $e) {
            Logger::warning('log.training_log_failed', ['error' => $e->getMessage()]);
        }
    }
}
