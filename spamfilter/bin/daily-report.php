#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Daily report: overview of the mails moved as spam, per mailbox.
 *
 * Called hourly (CLI or public/cron.php?job=daily-report) and sends one report
 * per mailbox once a day, from the configured hour on. With --force
 * (or &force=1) it is sent immediately. Delivery uses the SMTP settings of the
 * mailbox (or the global default).
 */

require __DIR__ . '/../src/bootstrap.php';

use App\Cron\JobRunner;
use App\Cron\WebCron;

WebCron::noteTrigger('daily-report', 'cli');
$result = JobRunner::run('daily-report', in_array('--force', $argv ?? [], true));
foreach ($result['lines'] as $line) {
    echo $line . "\n";
}
if ($result['lines'] === []) {
    echo $result['summary'] . "\n";
}
exit($result['ok'] ? 0 : 1);
