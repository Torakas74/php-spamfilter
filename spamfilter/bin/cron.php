#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Main run: every 15 minutes (via CLI cron or via public/cron.php?job=cron).
 *
 * The actual logic lives in App\Cron\JobRunner so that the classic
 * CLI cron job and the web call (public/cron.php) do exactly the same:
 * - one lock for the whole run (prevents overlapping)
 * - a separate lock per mailbox (a hanging mailbox does not block the others)
 * - timeout per mailbox
 * - heartbeat for the status page
 */

require __DIR__ . '/../src/bootstrap.php';

use App\Cron\JobRunner;
use App\Cron\WebCron;

WebCron::noteTrigger('cron', 'cli');
$result = JobRunner::run('cron');
foreach ($result['lines'] as $line) {
    echo $line . "\n";
}
if ($result['lines'] === []) {
    echo $result['summary'] . "\n";
}
exit($result['ok'] ? 0 : 1);
