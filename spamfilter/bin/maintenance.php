#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Maintenance: cleanup, retention, rotation.
 *
 * - clean up the spam folder (only messages older than the retention
 *   period – the inbox is never touched)
 * - clean up the quarantine
 * - trim spam_log to the retention period
 * - remove old login attempts, emergency requests and release links
 * - rotate Bayes generations
 *
 * Run via CLI or via public/cron.php?job=maintenance.
 */

require __DIR__ . '/../src/bootstrap.php';

use App\Cron\JobRunner;
use App\Cron\WebCron;

WebCron::noteTrigger('maintenance', 'cli');
$result = JobRunner::run('maintenance');
foreach ($result['lines'] as $line) {
    echo $line . "\n";
}
if ($result['lines'] === []) {
    echo $result['summary'] . "\n";
}
exit($result['ok'] ? 0 : 1);
