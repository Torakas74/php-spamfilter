<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Security\Access;
use App\Security\Auth;
use App\Config\Database;
use App\Config\Settings;
use App\Imap\ImapService;
use App\Security\Crypto;
use App\Security\Csrf;
use App\Spam\PatternMatcher;
use App\Support\Audit;
use App\Support\Mailer;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;

/**
 * Converts the input for the learning period into a timestamp.
 * Empty = unlimited (NULL). Accepts YYYY-MM-DD as well as "+7d".
 */
function parseLearningUntil(string $input): ?string
{
    $input = trim($input);
    if ($input === '') {
        return null;
    }
    if (preg_match('/^\+(\d+)d$/i', $input, $m) === 1) {
        return date('Y-m-d H:i:s', time() + ((int) $m[1]) * 86400);
    }
    $ts = strtotime($input);
    if ($ts === false) {
        return null;
    }
    // Only the date given → until the end of the day.
    if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $input) === 1) {
        $ts += 86399;
    }

    return date('Y-m-d H:i:s', $ts);
}

/**
 * Briefly connects to the mailbox after saving to check the chosen folders
 * against the server list. Connection errors are deliberately not reported
 * (that is what "Test IMAP" is for) – saving always happens.
 *
 * @return array<int,string> warnings (empty = everything is fine)
 */
function checkFoldersAfterSave(int $mailboxId): array
{
    $mailbox = Access::mailbox($mailboxId);
    if ($mailbox === null) {
        return [];
    }

    $service = null;
    try {
        $service = ImapService::forMailbox($mailbox);
        $folders = $service->listFolders();

        return ImapService::folderWarnings([
            'inbox'      => (string) $mailbox['inbox_folder'],
            'spam'       => (string) $mailbox['spam_folder'],
            'quarantine' => (string) $mailbox['quarantine_folder'],
        ], $folders);
    } catch (\Throwable) {
        return [];
    } finally {
        $service?->close();
    }
}

Page::requireMailboxUser();

$editId = Request::getInt('edit', 0);
$ruleMailboxId = Request::getInt('mailbox', 0);
$notice = '';
$noticeType = 'ok';

// Result of the last IMAP test (folder list), passed on through a session –
// a long list does not belong in the URL.
$imapTest = is_array($_SESSION['mailbox_imap_test'] ?? null) ? $_SESSION['mailbox_imap_test'] : null;

if (Request::isPost()) {
    if (!Csrf::checkRequest()) {
        Request::flash('error', \App\Support\Lang::t('x.the_form_has_expired_please_try_again', 'The form has expired. Please try again.'));
        Request::redirect('mailboxes.php');
    }

    $action = (string) Request::post('action', '');
    $id = Request::postInt('id', 0);

    if ($action === 'save') {
        $data = [
            'name'                => (string) Request::post('name', ''),
            'imap_host'           => (string) Request::post('imap_host', ''),
            'imap_port'           => Request::postInt('imap_port', 993),
            'imap_username'       => (string) Request::post('imap_username', ''),
            'imap_encryption'     => (string) Request::post('imap_encryption', 'ssl'),
            'imap_validate_cert'  => Request::postBool('imap_validate_cert') ? 1 : 0,
            'folder_separator'    => (string) Request::post('folder_separator', '.'),
            'inbox_folder'        => (string) Request::post('inbox_folder', 'INBOX'),
            'spam_folder'         => (string) Request::post('spam_folder', 'INBOX.Spam'),
            'threshold'           => min(0.99, max(0.10, Request::postFloat('threshold', 0.8))),
            'spam_mode'           => in_array((string) Request::post('spam_mode', 'spam'), ['spam', 'quarantine', 'mark', 'observe'], true)
                ? (string) Request::post('spam_mode', 'spam') : 'spam',
            'spam_prefix'         => trim((string) Request::post('spam_prefix', '[SPAM] ')),
            'learning_until'      => parseLearningUntil((string) Request::post('learning_until', '')),
            'quarantine_folder'   => (string) Request::post('quarantine_folder', ''),
            'quarantine_days'     => max(1, Request::postInt('quarantine_days', 7)),
            'spam_retention_days' => max(0, Request::postInt('spam_retention_days', 30)),
            'bayes_backend'       => in_array((string) Request::post('bayes_backend', ''), ['gecka', 'byjg', 'custom'], true)
                ? (string) Request::post('bayes_backend', '') : 'gecka',
            'use_bayes'           => Request::postBool('use_bayes') ? 1 : 0,
            'use_heuristics'      => Request::postBool('use_heuristics') ? 1 : 0,
            'use_blacklists'      => Request::postBool('use_blacklists') ? 1 : 0,
            'use_dnsbl'           => Request::postBool('use_dnsbl') ? 1 : 0,
            'auto_learn_spam'     => Request::postBool('auto_learn_spam') ? 1 : 0,
            'smtp_host'           => (string) Request::post('smtp_host', ''),
            'smtp_port'           => Request::postInt('smtp_port', 465),
            'smtp_username'       => (string) Request::post('smtp_username', ''),
            'smtp_encryption'     => (string) Request::post('smtp_encryption', 'ssl'),
            'smtp_from_addr'      => (string) Request::post('smtp_from_addr', ''),
            'report_enabled'      => Request::postBool('report_enabled') ? 1 : 0,
            'report_hour'         => max(0, min(23, Request::postInt('report_hour', 7))),
        ];
        $saEnabled = Request::post('sa_enabled', '');
        $data['sa_enabled'] = ($saEnabled === '') ? null : ((int) $saEnabled === 1 ? 1 : 0);

        $imapPassword = (string) Request::post('imap_password', '');
        $smtpPassword = (string) Request::post('smtp_password', '');

        $blocked = \App\Security\HostGuard::check($data['imap_host'], $data['imap_port'], 'imap')
            ?? (trim($data['smtp_host']) !== '' ? \App\Security\HostGuard::check(trim($data['smtp_host']), $data['smtp_port'], 'smtp') : null);
        if ($blocked !== null) {
            Request::flash('error', $blocked);
            Request::redirect('mailboxes.php' . ($id > 0 ? '?edit=' . $id : ''));
        }

        if (Access::mailboxNameTaken($data['name'], $id)) {
            Request::flash('error', \App\Support\Lang::t('u.mailbox_name_taken', 'You already have a mailbox with this name.'));
            Request::redirect('mailboxes.php' . ($id > 0 ? '?edit=' . $id : ''));
        }

        if ($id > 0) {
            $existing = Access::mailbox($id);
            if ($existing === null) {
                Request::flash('error', \App\Support\Lang::t('x.mailbox_not_found', 'Mailbox not found.'));
                Request::redirect('mailboxes.php');
            }

            $columns = $data;
            if ($imapPassword !== '') {
                $columns['imap_password_enc'] = Crypto::encrypt($imapPassword, 'imap:' . $id);
            }
            if ($smtpPassword !== '') {
                $columns['smtp_password_enc'] = Crypto::encrypt($smtpPassword, 'smtp:' . $id);
            }
            if (Access::updateMailbox($id, $columns)) {
                // Changed settings deserve a new attempt.
                \App\Support\MailboxErrors::clear($id, \App\Support\MailboxErrors::LOGIN);
                \App\Support\MailboxErrors::clear($id, \App\Support\MailboxErrors::SEND);
            }

            Audit::log('mailbox.update', 'mailbox', (string) $id, ['name' => $data['name']]);

            // Check the folders against the server (only when the IMAP configuration or the
            // folder settings changed – not on every save).
            $folderFields = ['folder_separator', 'inbox_folder', 'spam_folder', 'quarantine_folder'];
            $folderChanged = false;
            foreach ($folderFields as $field) {
                if ((string) ($existing[$field] ?? '') !== (string) $data[$field]) {
                    $folderChanged = true;
                }
            }
            $imapChanged = $folderChanged
                || (string) $existing['imap_host'] !== $data['imap_host']
                || (int) $existing['imap_port'] !== $data['imap_port']
                || (string) $existing['imap_username'] !== $data['imap_username']
                || (string) $existing['imap_encryption'] !== $data['imap_encryption']
                || (int) $existing['imap_validate_cert'] !== $data['imap_validate_cert']
                || $imapPassword !== '';
            $folderWarnings = [];
            if ($imapChanged) {
                $folderWarnings = checkFoldersAfterSave($id);
            }

            if ($folderWarnings !== []) {
                Request::flash('warn', sprintf(\App\Support\Lang::t('x.mailbox_saved_note', 'Mailbox saved. Note: %s'), implode(' ', $folderWarnings)));
            } else {
                Request::flash('ok', \App\Support\Lang::t('x.mailbox_saved', 'Mailbox saved.'));
            }
            Request::redirect('mailboxes.php?edit=' . $id);
        } else {
            if ($imapPassword === '') {
                Request::flash('error', \App\Support\Lang::t('x.the_imap_password_is_required_for_a_new_mail', 'The IMAP password is required for a new mailbox.'));
                Request::redirect('mailboxes.php');
            }
            $newId = Access::createMailbox($data + [
                'imap_password_enc' => Crypto::encrypt($imapPassword, 'imap:0'),
                'smtp_password_enc' => $smtpPassword !== '' ? Crypto::encrypt($smtpPassword, 'smtp:0') : null,
            ]);
            if ($newId === null) {
                Request::flash('error', \App\Support\Lang::t('u.mailbox_limit_reached', 'You have reached your mailbox limit.'));
                Request::redirect('mailboxes.php');
            }

            // Re-encrypt the passwords with the final ID (AAD)
            Access::updateMailbox($newId, ['imap_password_enc' => Crypto::encrypt($imapPassword, 'imap:' . $newId)]);
            if ($smtpPassword !== '') {
                Access::updateMailbox($newId, ['smtp_password_enc' => Crypto::encrypt($smtpPassword, 'smtp:' . $newId)]);
            }

            Audit::log('mailbox.create', 'mailbox', (string) $newId, ['name' => $data['name']]);
            Request::flash('ok', \App\Support\Lang::t('x.mailbox_created', 'Mailbox created.'));
            Request::redirect('mailboxes.php?edit=' . $newId);
        }

        Request::redirect('mailboxes.php');
    }

    if ($action === 'toggle' && $id > 0) {
        $mailbox = Access::mailbox($id);
        if ($mailbox !== null) {
            $newValue = (int) $mailbox['enabled'] === 1 ? 0 : 1;
            Access::updateMailbox($id, ['enabled' => $newValue]);
            \App\Support\MailboxErrors::clear($id, \App\Support\MailboxErrors::LOGIN);
            \App\Support\MailboxErrors::clear($id, \App\Support\MailboxErrors::SEND);
            Audit::log($newValue === 1 ? 'mailbox.enable' : 'mailbox.disable', 'mailbox', (string) $id);
            Request::flash('ok', $newValue === 1 ? \App\Support\Lang::t('x.mailbox_enabled', 'Mailbox enabled.') : \App\Support\Lang::t('x.mailbox_disabled', 'Mailbox disabled.'));
        }
        Request::redirect('mailboxes.php');
    }

    if ($action === 'delete' && $id > 0) {
        $mailbox = Access::mailbox($id);
        if ($mailbox !== null) {
            if (Access::deleteMailbox($id)) {
                Audit::log('mailbox.delete', 'mailbox', (string) $id, ['name' => $mailbox['name']]);
                Request::flash('ok', \App\Support\Lang::t('x.mailbox_deleted', 'Mailbox deleted. The mails on the server were not touched.'));
            } else {
                Request::flash('error', \App\Support\Lang::t('x.mailbox_busy_delete', 'The mailbox is being processed right now. Please try again.'));
            }
        }
        Request::redirect('mailboxes.php');
    }

    if ($action === 'test_imap' && $id > 0) {
        $mailbox = Access::mailbox($id);
        $test = ['mailbox_id' => $id, 'ok' => false, 'error' => '', 'folders' => [], 'delimiter' => '', 'hints' => [], 'at' => time()];
        if ($mailbox !== null) {
            $service = null;
            try {
                $service = ImapService::forMailbox($mailbox);
                $folders = $service->listFolders();
                $delimiter = $service->folderDelimiter();
                $overview = ImapService::folderOverview($folders, $delimiter);
                $test['ok'] = true;
                $test['folders'] = $overview['folders'];
                $test['delimiter'] = $overview['delimiter'];
                $test['hints'] = $overview['hints'];
                if ($folders === []) {
                    $test['error'] = \App\Support\Lang::t('x.the_connection_worked_but_the_server_reporte', 'The connection worked, but the server reported no folders (LIST returned an empty list).');
                }
            } catch (\Throwable $e) {
                $test['error'] = $e->getMessage();
            } finally {
                $service?->close();
            }
        }
        $_SESSION['mailbox_imap_test'] = $test;
        Request::redirect('mailboxes.php?edit=' . $id);
    }

    if ($action === 'test_smtp' && $id > 0) {
        $mailbox = Access::mailbox($id);
        // Test mails only go to the user's own confirmed address.
        $recipient = \App\Security\Users::verifiedEmail(Auth::userId());
        if ($mailbox !== null && $recipient === null) {
            Request::flash('error', \App\Support\Lang::t('u.verify_first', 'Please confirm your email address on the Security page first.'));
        } elseif ($mailbox !== null && \App\Security\RateLimiter::tooMany('test_mail', 'u:' . Auth::userId(), 5, 60)) {
            Request::flash('error', \App\Support\Lang::t('u.too_many_mails', 'Too many emails. Please try again in an hour.'));
        } elseif ($mailbox !== null) {
            \App\Security\RateLimiter::record('test_mail', 'u:' . Auth::userId(), true);
            $config = \App\Report\DailyReport::smtpConfig($mailbox);
            $ok = Mailer::send(
                $recipient,
                \App\Support\Lang::t('x.testmail_subject', '[Spamfilter] Test mail'),
                \App\Support\Lang::t('x.this_mail_was_sent_by_the_spam_filter_interf', '<p>This mail was sent by the spam filter interface.</p>'),
                \App\Support\Lang::t('x.this_mail_was_sent_by_the_spam_filter_interf_2', 'This mail was sent by the spam filter interface.'),
                $config
            );
            if ($ok) {
                \App\Support\MailboxErrors::clear($id, \App\Support\MailboxErrors::SEND);
            } else {
                \App\Support\MailboxErrors::record($id, \App\Support\MailboxErrors::SEND, Mailer::lastError());
            }
            Request::flash($ok ? 'ok' : 'error', $ok
                ? sprintf(\App\Support\Lang::t('x.testmail_sent_to', 'Test mail sent to %s.'), $recipient)
                : \App\Support\Lang::t('x.sending_failed_check_the_smtp_configuration', 'Sending failed (check the SMTP configuration).'));
        }
        Request::redirect('mailboxes.php?edit=' . $id);
    }

    if ($action === 'rule_save') {
        $kind = (string) Request::post('rule_kind', 'whitelist');
        $pattern = trim((string) Request::post('rule_pattern', ''));
        $field = (string) Request::post('rule_field', 'from_email');
        $scope = (string) Request::post('rule_scope', 'mailbox');
        $ruleMailbox = Request::postInt('rule_mailbox_id', 0);
        $points = Request::postInt('rule_points', $kind === 'blacklist' ? 5 : 0);
        $hard = Request::postBool('rule_hard') ? 1 : 0;

        if ($pattern === '' || !PatternMatcher::isValid($pattern)) {
            Request::flash('error', \App\Support\Lang::t('x.the_pattern_is_invalid', 'The pattern is invalid.'));
        } else {
            $saved = Access::saveRule(0, [
                'kind'       => in_array($kind, ['whitelist', 'blacklist'], true) ? $kind : 'whitelist',
                'pattern'    => $pattern,
                'field'      => in_array($field, ['from_email', 'from_domain', 'subject', 'body'], true) ? $field : 'from_email',
                'scope'      => $scope,
                'mailbox_id' => $ruleMailbox,
                'points'     => $points,
                'hard'       => $hard,
            ]);
            if ($saved) {
                Audit::log('rule.create', 'rule', $pattern, ['kind' => $kind]);
                Request::flash('ok', \App\Support\Lang::t('x.rule_saved', 'Rule saved.'));
            } else {
                Request::flash('error', \App\Support\Lang::t('u.rule_not_found', 'Rule or mailbox not found.'));
            }
        }
        Request::redirect('mailboxes.php?mailbox=' . $ruleMailbox);
    }

    if ($action === 'rule_delete') {
        $ruleId = Request::postInt('rule_id', 0);
        $rule = Access::deleteRule($ruleId);
        if ($rule !== null) {
            Audit::log('rule.delete', 'rule', (string) $ruleId, ['pattern' => $rule['pattern']]);
            Request::flash('ok', \App\Support\Lang::t('x.rule_deleted', 'Rule deleted.'));
        }
        Request::redirect('mailboxes.php?mailbox=' . Request::postInt('rule_mailbox_id', 0));
    }

    if ($action === 'rule_test') {
        $address = trim((string) Request::post('test_address', ''));
        $testMailbox = Request::postInt('test_mailbox_id', 0);
        $result = Access::testAddress($address, $testMailbox);
        if ($result === null) {
            Request::flash('error', \App\Support\Lang::t('x.mailbox_not_found', 'Mailbox not found.'));
            Request::redirect('mailboxes.php');
        }
        $text = match ($result['decision']) {
            'whitelist' => \App\Support\Lang::t('x.the_address_is_protected_by_the_whitelist', 'The address is protected by the whitelist.'),
            'blacklist' => \App\Support\Lang::t('x.the_address_is_listed_as_a_blacklist_entry', 'The address is listed as a blacklist entry.'),
            default     => \App\Support\Lang::t('x.no_rule_applies_to_this_address', 'No rule applies to this address.'),
        };
        Request::flash($result['decision'] === 'none' ? 'warn' : 'ok', $text);
        Request::redirect('mailboxes.php?mailbox=' . $testMailbox);
    }
}

$notice = (string) Request::get('notice', '');

$editMailbox = null;
if ($editId > 0) {
    $editMailbox = Access::mailbox($editId);
    if ($editMailbox === null) {
        Request::flash('error', \App\Support\Lang::t('x.mailbox_not_found', 'Mailbox not found.'));
        Request::redirect('mailboxes.php');
    }
}

// An IMAP test only belongs to the mailbox currently being edited.
if ($imapTest !== null && (int) ($imapTest['mailbox_id'] ?? 0) !== $editId) {
    $imapTest = null;
}

$mailboxes = Access::mailboxes();
if (Access::mailbox($ruleMailboxId) === null) {
    $ruleMailboxId = 0;
}

$form = $editMailbox ?? [
    'id' => 0, 'name' => '', 'imap_host' => '', 'imap_port' => 993, 'imap_username' => '',
    'imap_encryption' => 'ssl', 'imap_validate_cert' => 1, 'folder_separator' => '.',
    'inbox_folder' => 'INBOX', 'spam_folder' => 'INBOX.Spam', 'threshold' => 0.8,
    'spam_mode' => 'spam', 'spam_prefix' => '[SPAM] ', 'learning_until' => null,
    'sa_enabled' => null,
    'quarantine_folder' => '', 'quarantine_days' => 7,
    'spam_retention_days' => 30, 'bayes_backend' => 'gecka', 'use_bayes' => 1,
    'use_heuristics' => 1, 'use_blacklists' => 1, 'use_dnsbl' => 1, 'auto_learn_spam' => 0,
    'smtp_host' => '', 'smtp_port' => 465, 'smtp_username' => '', 'smtp_encryption' => 'ssl',
    'smtp_from_addr' => '', 'report_enabled' => 1, 'report_hour' => 7,
];

// --- IMAP folders: result of the last test ---------------------------------
$folderList = [];
$folderDelimiter = '';
$folderHints = [];
$folderListError = '';
if ($imapTest !== null) {
    if (!empty($imapTest['ok'])) {
        $folderList = array_values(array_map('strval', (array) ($imapTest['folders'] ?? [])));
        $folderDelimiter = (string) ($imapTest['delimiter'] ?? '');
        $folderHints = (array) ($imapTest['hints'] ?? []);
        if ($folderList === []) {
            $folderListError = (string) ($imapTest['error'] ?? \App\Support\Lang::t('x.no_folders_found', 'No folders found.'));
        }
    } else {
        $folderListError = (string) ($imapTest['error'] ?? \App\Support\Lang::t('x.unknown_error_2', 'Unknown error.'));
    }
}

// Folder selection: as long as there is no folder list, the input fields stay
// (manual entry); after a successful IMAP test they turn into select boxes
// with all folders of the server.
$useSelects = $folderList !== [];
$separator = (string) ($form['folder_separator'] ?? '.');
if ($useSelects && ($separator === '' || $folderDelimiter !== '' && $separator !== $folderDelimiter)) {
    // The server's delimiter wins as soon as it has been detected.
    if ($folderDelimiter !== '') {
        $separator = $folderDelimiter;
    }
}
if ($separator === '') {
    $separator = '.';
}
$delimiterLabel = $separator === '/' ? \App\Support\Lang::t('x.slash', 'Slash ( / )') : ($separator === '.' ? 'Punkt ( . )' : $separator);
$suggestedSpam = 'INBOX' . $separator . 'Spam';
$suggestedQuarantine = 'INBOX' . $separator . \App\Support\Lang::t('x.quarantine', 'Quarantine');

$selectedInbox = (string) ($form['inbox_folder'] ?? 'INBOX');
$selectedSpam = (string) ($form['spam_folder'] ?? $suggestedSpam);
$selectedQuarantine = (string) ($form['quarantine_folder'] ?? '');

$folderWarnings = $useSelects ? ImapService::folderWarnings([
    'inbox'      => $selectedInbox,
    'spam'       => $selectedSpam,
    'quarantine' => $selectedQuarantine,
], $folderList) : [];

// Rules
$rules = [];
if ($ruleMailboxId > 0) {
    $rules = Access::rulesFor($ruleMailboxId);
}

Page::render(\App\Support\Lang::t('x.mailbox_management', 'Mailbox management'), Template::render('mailboxes', [
    'notice'           => $notice,
    'noticeType'       => $noticeType,
    'mailboxes'        => $mailboxes,
    'editMailbox'      => $editMailbox,
    'editId'           => $editId,
    'ruleMailboxId'    => $ruleMailboxId,
    'imapTest'         => $imapTest,
    'form'             => $form,
    'folderList'       => $folderList,
    'folderDelimiter'  => $folderDelimiter,
    'folderHints'      => $folderHints,
    'folderListError'  => $folderListError,
    'useSelects'       => $useSelects,
    'separator'        => $separator,
    'delimiterLabel'   => $delimiterLabel,
    'suggestedSpam'    => $suggestedSpam,
    'suggestedQuarantine'=> $suggestedQuarantine,
    'selectedInbox'    => $selectedInbox,
    'selectedSpam'     => $selectedSpam,
    'selectedQuarantine'=> $selectedQuarantine,
    'folderWarnings'   => $folderWarnings,
    'rules'            => $rules,
    'reportAddress'    => \App\Security\Users::verifiedEmail(Auth::userId()),
]));
