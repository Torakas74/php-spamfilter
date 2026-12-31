<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Config\Database;
use App\Security\Auth;
use App\Security\Csrf;
use App\Spam\ReleaseToken;
use App\Support\Audit;
use App\Support\Logger;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;

Auth::startSession();

$token = (string) (Request::get('token', '') ?: Request::post('token', ''));
$message = '';
$row = $token !== '' ? ReleaseToken::find($token) : null;

// The logged UID is only valid in the inbox. So the message is looked up by the
// mail key of the log entry.
$log = null;
if ($row !== null && $row['log_id'] !== null) {
    $log = Database::fetchOne(
        'SELECT `from_addr`, `subject`, `created_at`, `mail_key` FROM `spam_log` WHERE `id` = ? AND `mailbox_id` = ?',
        [(int) $row['log_id'], (int) $row['mailbox_id']]
    );
}

if (Request::isPost() && Csrf::checkRequest()) {
    $mailbox = $row === null ? null : Database::fetchOne('SELECT * FROM `mailboxes` WHERE `id` = ? AND ' . \App\Security\Users::ACTIVE_OWNER_SQL, [(int) $row['mailbox_id']]);

    if ($row === null || $row['used_at'] !== null || strtotime((string) $row['expires_at']) < time()) {
        $message = \App\Support\Lang::t('x.the_link_has_expired_or_has_already_been_use', 'The link has expired or has already been used.');
    } elseif ($mailbox === null) {
        $message = \App\Support\Lang::t('u.mailbox_unavailable', 'This mailbox is not available.');
    } elseif (($log['mail_key'] ?? '') === '') {
        $message = \App\Support\Lang::t('x.this_link_is_outdated_please_release_the_mes', 'This link is outdated. Please release the message in the interface.');
    } else {
        $mailboxId = (int) $mailbox['id'];
        $service = null;
        try {
            $service = \App\Imap\ImapService::forMailbox($mailbox);
            $inboxFolder = (string) $mailbox['inbox_folder'];
            $found = \App\Spam\MailKey::find(
                $service,
                [(string) ($mailbox['quarantine_folder'] ?? ''), (string) ($mailbox['spam_folder'] ?? 'INBOX.Spam')],
                (string) $log['mail_key']
            );

            if ($found === null) {
                // The link stays valid, nothing has happened.
                $message = \App\Support\Lang::t('x.the_message_is_no_longer_in_the_spam_or_quar', 'The message is no longer in the spam or quarantine folder.');
            } elseif (ReleaseToken::consume($token) === null) {
                $message = \App\Support\Lang::t('x.the_link_has_expired_or_has_already_been_use', 'The link has expired or has already been used.');
            } else {
                $uid = $found['uid'];
                $released = $service->fetch($uid);
                // Log before moving, otherwise a concurrent run could sort the message away
                // again.
                \App\Spam\MailboxRunner::logAction($mailboxId, $uid, $released, 'released', 0.0, 0, \App\Support\Lang::t('x.release_link', 'Release link'));

                if ($service->move($uid, $inboxFolder)) {
                    $message = \App\Support\Lang::t('x.the_message_was_moved_back_to_the_inbox_and', 'The message was moved back to the inbox and learned as ham.');
                    Audit::log('release.grant', 'mailbox', (string) $mailboxId, ['uid' => $uid]);
                    Logger::info('log.released', ['mailbox' => $mailboxId, 'uid' => $uid]);

                    $processor = new \App\Spam\SpamProcessor($mailbox);
                    if (!\App\Spam\Training::learn($processor, $mailboxId, $released, false)) {
                        $message .= \App\Support\Lang::t('x.learning_was_not_possible_no_bayes_backend', ' (Learning was not possible – no Bayes backend is available.)');
                    }

                    Database::execute(
                        'INSERT INTO `training_log` (`mailbox_id`, `uid`, `label`) VALUES (?, ?, \'ham\')',
                        [$mailboxId, $uid]
                    );
                } else {
                    $message = \App\Support\Lang::t('x.the_message_could_not_be_moved_please_releas', 'The message could not be moved. Please release it in the interface.');
                }
            }
        } catch (\Throwable $e) {
            Logger::warning('log.release_failed', ['error' => $e->getMessage(), 'mailbox' => $mailboxId]);
            $message = \App\Support\Lang::t('x.the_release_failed_please_try_again_later', 'The release failed. Please try again later.');
        } finally {
            $service?->close();
        }
    }
    $row = null;
}

Page::renderNeutral(\App\Support\Lang::t('x.release', 'Release'), Template::render('release', [
    'message' => $message,
    'row'     => $row,
    'token'   => $token,
    'log'     => $log,
]));
