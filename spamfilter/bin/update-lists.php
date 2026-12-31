#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Daily list update.
 *
 * Downloads the external spam lists and stores them locally in
 * storage/lists/. The filter itself NEVER fetches anything at run time –
 * only this job does (CLI or public/cron.php?job=update-lists).
 */

require __DIR__ . '/../src/bootstrap.php';

use App\Cron\JobRunner;
use App\Cron\WebCron;

WebCron::noteTrigger('update-lists', 'cli');
$result = JobRunner::run('update-lists');
foreach ($result['lines'] as $line) {
    echo $line . "\n";
}
if ($result['lines'] === []) {
    echo $result['summary'] . "\n";
}
exit($result['ok'] ? 0 : 1);
