#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Daily update of the SpamAssassin rules.
 *
 * Loads the current rule set into storage/sa-rules/. Without this job (CLI
 * or public/cron.php?job=update-rules) a server has no rules.
 */

require __DIR__ . '/../src/bootstrap.php';

use App\Cron\JobRunner;
use App\Cron\WebCron;

WebCron::noteTrigger('update-rules', 'cli');
$result = JobRunner::run('update-rules');
foreach ($result['lines'] as $line) {
    echo $line . "\n";
}
if ($result['lines'] === []) {
    echo $result['summary'] . "\n";
}
exit($result['ok'] ? 0 : 1);
