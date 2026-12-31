#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Initial setup: checks the environment and installs the matching packages.
 *
 * Usage:  php bin/setup.php [--composer]
 */

require __DIR__ . '/../src/bootstrap.php';

use App\Config\Config;
use App\Config\Platform;
use App\Support\Logger;

Logger::channel('setup');

echo "== Umgebung ==\n";
printf("PHP:            %s (%s)\n", PHP_VERSION, PHP_BINARY);
printf("IMAP-Treiber:   %s\n", Platform::imapDriver());
printf("ext-imap:       %s\n", extension_loaded('imap') ? \App\Support\Lang::t('x.available', 'available') : \App\Support\Lang::t('x.missing_pecl_required', 'missing (PECL required)'));
printf("ext-intl:       %s\n", extension_loaded('intl') ? \App\Support\Lang::t('x.available', 'available') : \App\Support\Lang::t('x.missing', 'missing'));
printf("ext-mbstring:   %s\n", extension_loaded('mbstring') ? \App\Support\Lang::t('x.available', 'available') : \App\Support\Lang::t('x.missing', 'missing'));
printf("PDO MySQL:      %s\n", extension_loaded('pdo_mysql') ? \App\Support\Lang::t('x.available', 'available') : \App\Support\Lang::t('x.missing', 'missing'));
printf(\App\Support\Lang::t('x.key_s', "Key:            %s\n"), (string) Config::get('APP_ENCRYPTION_KEY', '') !== '' ? \App\Support\Lang::t('x.set', 'set') : \App\Support\Lang::t('x.missing_please_set_app_encryption_key', 'MISSING – please set APP_ENCRYPTION_KEY'));

echo "\n== Pakete ==\n";
$packages = [];
if (extension_loaded('imap')) {
    $packages[] = 'ssilence/php-imap-client:^3.0';
}
if (extension_loaded('intl')) {
    $packages[] = 'gecka/spamfilter:^1.0';
}
if (PHP_VERSION_ID >= 80300) {
    $packages[] = 'byjg/text-classifier:^6.0';
}
$packages[] = 'bacon/bacon-qr-code:^3.1';

$commands = [];
$commands[] = 'composer install';
foreach ($packages as $package) {
    $commands[] = 'composer require --no-scripts ' . $package;
}
$commands[] = 'vendor/bin/spamfilter-background --to=storage/background de en';

foreach ($commands as $command) {
    echo '  ' . $command . "\n";
}

$runComposer = in_array('--composer', $argv, true);
if ($runComposer) {
    if (!function_exists('exec')) {
        echo \App\Support\Lang::t('x.exec_is_disabled_please_run_the_commands_ab', "\nexec() is disabled – please run the commands above manually.\n");
        exit(1);
    }
    echo \App\Support\Lang::t('x.execution', "\n== Execution ==\n");
    foreach ($commands as $command) {
        echo '> ' . $command . "\n";
        $output = [];
        $code = 0;
        exec($command . ' 2>&1', $output, $code);
        foreach ($output as $line) {
            echo '  ' . $line . "\n";
        }
        if ($code !== 0) {
            printf(\App\Support\Lang::t('x.command_failed', '  (command failed, code %d)') . "\n", $code);
        }
    }
} else {
    echo \App\Support\Lang::t('x.with_composer_the_commands_are_executed_dir', "\nWith --composer the commands are executed directly.\n");
}

echo "\n== Verzeichnisse ==\n";
foreach (['', 'lists', 'background', 'bayes', 'locks', 'logs', 'tmp'] as $sub) {
    $path = Config::storage($sub);
    if (!is_dir($path)) {
        @mkdir($path, 0700, true);
    }
    printf("%-24s %s\n", $path, is_writable($path) ? \App\Support\Lang::t('x.writable', 'writable') : \App\Support\Lang::t('x.not_writable', 'NOT writable'));
}

echo \App\Support\Lang::t('x.next_steps', "\nNext steps:\n");
echo \App\Support\Lang::t('x.step_schema', '  1. Import the schema:  mysql -u <user> -p <db> < database/schema.sql'), "\n";
echo \App\Support\Lang::t('x.step_password', '  2. Set the admin password: php bin/init-admin.php'), "\n";
echo \App\Support\Lang::t('x.step_cron', '  3. Set up the cron jobs (see README.md)'), "\n";
echo \App\Support\Lang::t('x.4_create_a_mailbox_and_click_test_imap', " 4. Create a mailbox and click 'Test IMAP'\n");
