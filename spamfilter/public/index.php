<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Security\Access;
use App\Security\Csrf;
use App\Spam\MailboxRunner;
use App\Support\Audit;
use App\Support\Lang;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;

Page::requireLogin();

if (Request::isPost()) {
    if (!Csrf::checkRequest()) {
        Request::flash('error', Lang::t('form_expired', 'The form has expired. Please try again.'));
        Request::redirect('index.php');
    }

    $action = (string) Request::post('action', '');
    $mailboxId = Request::postInt('mailbox_id', 0);

    if ($action === 'run' && $mailboxId > 0) {
        $mailbox = Access::mailbox($mailboxId);
        if ($mailbox !== null) {
            $lastRun = strtotime((string) ($mailbox['last_run_at'] ?? ''));
            if ($lastRun !== false && (time() - $lastRun) < 300) {
                Request::flash('warn', Lang::t('too_frequent', 'This mailbox was processed less than 5 minutes ago.'));
            } else {
                set_time_limit(120);
                $result = MailboxRunner::run($mailbox, ['manual' => true]);
                Audit::log('mailbox.run', 'mailbox', (string) $mailboxId, [
                    'status' => $result['status'],
                    'moved'  => $result['moved'],
                    'marked' => $result['marked'] ?? 0,
                    'kept'   => $result['kept'],
                ]);
                if ($result['status'] === 'busy') {
                    Request::flash('warn', Lang::t('mailbox_busy', 'This mailbox is being processed right now. Please try again in a moment.'));
                } elseif ($result['status'] === 'error') {
                    Request::flash('error', sprintf(Lang::t('error_status', 'Error: %s'), $result['error']));
                } else {
                    $marked = (int) ($result['marked'] ?? 0);
                    $parts = [];
                    if ($result['moved'] - $marked > 0) {
                        $parts[] = sprintf(Lang::t('run_moved', '%d moved'), $result['moved'] - $marked);
                    }
                    if ($marked > 0) {
                        $parts[] = sprintf(Lang::t('run_marked', '%d marked in subject'), $marked);
                    }
                    if ($result['observed'] > 0) {
                        $parts[] = sprintf(Lang::t('run_observed', '%d detected, nothing changed'), $result['observed']);
                    }
                    $parts[] = sprintf(Lang::t('run_kept', '%d kept'), $result['kept']);
                    Request::flash('ok', sprintf(Lang::t('mailbox_processed', 'Mailbox processed: %s (%d ms).'), implode(', ', $parts), (int) $result['ms']));
                }
            }
        }
        Request::redirect('index.php');
    }
}

$mailboxes = Access::mailboxes(true);
$stats = Access::dashboardStats();

$heartbeatFile = dirname(__DIR__) . '/storage/heartbeat.json';
$heartbeat = null;
if (is_file($heartbeatFile)) {
    $decoded = json_decode((string) @file_get_contents($heartbeatFile), true);
    if (is_array($decoded)) {
        $heartbeat = $decoded;
    }
}

Page::render(Lang::t('dashboard_title', 'Dashboard'), Template::render('index', [
    'heartbeat' => $heartbeat,
    'stats'     => $stats,
    'mailboxes' => $mailboxes,
]));
