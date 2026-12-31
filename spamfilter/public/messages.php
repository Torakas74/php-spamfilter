<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Security\Access;
use App\Security\Csrf;
use App\Support\MessageActions;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;

Page::requireMailboxUser();

$mailboxId = Request::getInt('mailbox', 0);
$mailboxes = Access::mailboxes(true);

if ($mailboxes === []) {
    Page::render(\App\Support\Lang::t('x.mailboxes', 'Mailboxes'), \App\Support\Lang::t('x.no_active_mailbox', '<div class="alert warn">There is no active mailbox. Please create or enable one in <a href="mailboxes.php">Mailbox management</a>.</div>'));
    exit;
}

if (Request::isPost()) {
    if (!Csrf::checkRequest()) {
        Request::flash('error', \App\Support\Lang::t('x.the_form_has_expired_please_try_again', 'The form has expired. Please try again.'));
        Request::redirect('messages.php?mailbox=' . $mailboxId);
    }

    $action = (string) Request::post('action', '');
    $uid = Request::postInt('uid', 0);
    $target = (string) Request::post('target_folder', '');
    $folder = (string) Request::post('from_folder', 'INBOX');

    $mailbox = Access::mailbox($mailboxId);
    if ($mailbox === null) {
        Request::flash('error', \App\Support\Lang::t('x.mailbox_not_found', 'Mailbox not found.'));
        Request::redirect('messages.php');
    }
    if ($uid > 0) {
        $result = MessageActions::apply($action, $mailbox, $uid, $target, $folder);
        Request::flash($result['ok'] ? 'ok' : 'error', $result['message']);
    }

    $page = Request::postInt('page', 0);
    Request::redirect('messages.php?mailbox=' . $mailboxId . '&folder=' . urlencode($folder) . ($page > 0 ? '&page=' . $page : ''));
}

$mailbox = null;
foreach ($mailboxes as $entry) {
    if ((int) $entry['id'] === $mailboxId) {
        $mailbox = $entry;
        break;
    }
}
if ($mailbox === null) {
    $mailbox = $mailboxes[0];
    $mailboxId = (int) $mailbox['id'];
}

$folder = (string) Request::get('folder', (string) $mailbox['inbox_folder']);
if (Request::get('view_all') === '1') {
    $_SESSION['view_all_folders'] = true;
} elseif (Request::get('view_all') === '0') {
    unset($_SESSION['view_all_folders']);
}
$viewAllFolders = isset($_SESSION['view_all_folders']);
$page = max(0, Request::getInt('page', 0));
$perPage = 25;
$detailUid = Request::getInt('uid', 0);

$folders = [];
$messages = [];
$error = '';
$service = null;
$delimiter = '.';
$formatted = null;
$uids = [];
$detailMessage = null;
$decision = null;
$fullText = '';

try {
    $service = \App\Imap\ImapService::forMailbox($mailbox);
    $folders = $service->listFolders();

    $service->selectFolder($folder);
    $delimiter = $service->folderDelimiter();
    $uids = $service->searchUids('ALL', 400);
    $slice = array_slice($uids, $page * $perPage, $perPage);

    foreach ($slice as $uid) {
        $header = $service->driver()->fetchHeader($uid);
        $messages[] = ['uid' => $uid, 'header' => $header];
    }

    if ($detailUid > 0) {
        $detail = $service->fetch($detailUid, 200000, true);
        $detailMessage = $detail;
        // The formatted view is only prepared on explicit request.
        if (Request::get('view') === 'html' && $detail?->hasHtmlPart) {
            $formatted = \App\Support\MailHtml::render(
                $service->getRawHtmlBody($detailUid, 200000),
                \App\Config\UserSettings::runAs((int) \App\Security\Auth::userId(), static fn (): string => \App\Config\Settings::getString('mailview.show_target', 'suspicious'))
            );
        }
    }
} catch (\Throwable $e) {
    $error = $e->getMessage();
    \App\Support\Logger::error('log.imap_messages_error', ['error' => $error, 'trace' => $e->getTraceAsString()]);
}

// Detail data: spam score and raw data for the detail view
if ($detailMessage !== null && $service !== null) {
    $processor = new \App\Spam\SpamProcessor($mailbox);
    $decision = $processor->score($detailMessage);

    $raw = $service->fetchRaw((int) $detailMessage->uid);
    $fullText = $raw['raw'] !== '' ? $raw['raw'] : $detailMessage->text;
}

Page::render(\App\Support\Lang::t('x.mailboxes', 'Mailboxes'), Template::render('messages', [
    'mailboxes'      => $mailboxes,
    'mailbox'        => $mailbox,
    'mailboxId'      => $mailboxId,
    'folder'         => $folder,
    'folders'        => $folders,
    'messages'       => $messages,
    'uids'           => $uids,
    'error'          => $error,
    'page'           => $page,
    'perPage'        => $perPage,
    'viewAllFolders' => $viewAllFolders,
    'detailMessage'  => $detailMessage,
    'decision'       => $decision,
    'fullText'       => $fullText,
    'formatted'      => $formatted,
]));
