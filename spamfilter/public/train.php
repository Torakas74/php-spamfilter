<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Security\Access;
use App\Imap\ImapService;
use App\Support\MessageActions;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;
use App\Security\Csrf;

Page::requireMailboxUser();

$mailboxes = Access::mailboxes(true);
if ($mailboxes === []) {
    Page::render(\App\Support\Lang::t('x.training_title', 'Training'), \App\Support\Lang::t('x.no_active_mailbox', '<div class="alert warn">There is no active mailbox. Please create or enable one in <a href="mailboxes.php">Mailbox management</a>.</div>'));
    exit;
}

$mailboxId = Request::getInt('mailbox', (int) $mailboxes[0]['id']);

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

if (Request::isPost()) {
    if (!Csrf::checkRequest()) {
        Request::flash('error', \App\Support\Lang::t('x.the_form_has_expired_please_try_again', 'The form has expired. Please try again.'));
        Request::redirect('train.php?mailbox=' . $mailboxId);
    }

    $action = (string) Request::post('action', '');
    $uid = Request::postInt('uid', 0);
    $folder = (string) Request::post('from_folder', '');

    // The requested ID counts, not the one chosen as a substitute.
    $mailbox = Access::mailbox(Request::getInt('mailbox', $mailboxId));
    if ($mailbox === null) {
        Request::flash('error', \App\Support\Lang::t('x.mailbox_not_found', 'Mailbox not found.'));
        Request::redirect('train.php');
    }
    if ($uid > 0) {
        $result = MessageActions::apply($action, $mailbox, $uid, '', $folder);
        Request::flash($result['ok'] ? 'ok' : 'error', $result['message']);
    }

    Request::redirect('train.php?mailbox=' . $mailboxId);
}

$inboxFolder = (string) $mailbox['inbox_folder'];
$spamFolder = (string) $mailbox['spam_folder'];

// Search the folders and prepare the messages
$sections = [];
foreach ([['folder' => $inboxFolder, 'label' => \App\Support\Lang::t('x.inbox_label', 'Inbox')], ['folder' => $spamFolder, 'label' => \App\Support\Lang::t('x.spam_folder', 'Spam folder')]] as $sectionData) {
    $folderName = $sectionData['folder'];
    $label = $sectionData['label'];
    $rows = [];
    $error = '';

    try {
        $service = ImapService::forMailbox($mailbox);
        $service->selectFolder($folderName);
        $uids = array_reverse($service->searchUids('ALL', 40));
        foreach ($uids as $uid) {
            $rows[] = ['uid' => $uid, 'header' => $service->driver()->fetchHeader($uid)];
        }
        $service->close();
    } catch (\Throwable $e) {
        $error = $e->getMessage();
    }

    $sections[] = [
        'folder' => $folderName,
        'label' => $label,
        'rows' => $rows,
        'error' => $error,
    ];
}

Page::render(\App\Support\Lang::t('x.training_title', 'Training'), Template::render('train', [
    'mailboxes'  => $mailboxes,
    'mailbox'    => $mailbox,
    'mailboxId'  => $mailboxId,
    'sections'   => $sections,
]));
