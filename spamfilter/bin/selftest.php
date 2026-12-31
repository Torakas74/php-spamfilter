#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Self-test: checks the installation (encryption, TOTP, database,
 * storage, lists, cron job, IMAP per mailbox).
 */

require __DIR__ . '/../src/bootstrap.php';

use App\Support\Logger;
use App\Support\SelfTest;

Logger::channel('selftest');

$results = SelfTest::run();

$failed = 0;
foreach ($results as $row) {
    if (!$row['ok']) {
        $failed++;
    }
    printf("%-40s %-8s %s\n", $row['name'], $row['ok'] ? 'OK' : \App\Support\Lang::t('x.error_3', 'ERROR'), $row['info']);
}

printf(\App\Support\Lang::t('x.d_checks_d_failed', "\n%d checks, %d failed.\n"), count($results), $failed);
exit($failed > 0 ? 1 : 0);
