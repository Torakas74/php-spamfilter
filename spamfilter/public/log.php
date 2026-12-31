<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Security\Auth;
use App\Security\Access;
use App\Support\Logger;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;

Page::requireLogin();
// The system log contains addresses and subject lines of all mailboxes: admin only.
$system = Auth::isAdmin();

$mailboxId = Request::getInt('mailbox', 0);
$limit = min(500, max(10, Request::getInt('limit', 100)));

$entries = Access::logEntries($mailboxId, $limit);
$channel = (string) Request::get('channel', 'cron');
$channel = in_array($channel, Logger::CHANNELS, true) ? $channel : 'cron';
$dates = Logger::dates();
$date = (string) Request::get('date', '');
$date = in_array($date, $dates, true) ? $date : date('Y-m-d');

if ($system && Request::get('download', '') === '1') {
    $file = Logger::path($channel, $date);
    if ($file !== null) {
        header('Content-Type: text/plain; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . basename($file) . '"');
        header('X-Content-Type-Options: nosniff');
        readfile($file);
        exit;
    }
}

$level = (string) Request::get('level', '');
$level = in_array($level, ['info', 'warning', 'error'], true) ? $level : '';
$search = mb_substr(trim((string) Request::get('q', '')), 0, 100);
$count = min(5000, max(50, Request::getInt('lines', 200)));
$lines = $system ? Logger::tail($channel, $count, $date, $level, $search) : [];

$days = in_array(Request::getInt('days', 30), [7, 30, 90], true) ? Request::getInt('days', 30) : 30;

Page::render(\App\Support\Lang::t('x.log', 'Log'), Template::render('log', [
    'system'    => $system,
    'days'      => $days,
    'stats'     => Access::statistics($days, $mailboxId),
    'entries'   => $entries,
    'lines'     => $lines,
    'channel'   => $channel,
    'date'      => $date,
    'dates'     => $dates,
    'level'     => $level,
    'search'    => $search,
    'count'     => $count,
    'mailboxId' => $mailboxId,
    'limit'     => $limit,
]));
