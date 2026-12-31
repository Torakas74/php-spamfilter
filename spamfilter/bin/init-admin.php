#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Sets the admin password.
 *
 * Usage:  php bin/init-admin.php            (interactive prompt)
 *         php bin/init-admin.php "myPassword1234"
 */

require __DIR__ . '/../src/bootstrap.php';

use App\Security\Auth;
use App\Support\Logger;

Logger::channel('setup');

$password = $argv[1] ?? '';

if ($password === '') {
    if (!defined('STDIN')) {
        echo \App\Support\Lang::t('x.please_pass_the_password_as_an_argument', "Please pass the password as an argument.\n");
        exit(1);
    }
    echo \App\Support\Lang::t('x.new_admin_password_at_least_12_characters', 'New admin password (at least 12 characters): ');
    $handle = fopen('php://stdin', 'r');
    $password = trim((string) fgets($handle));
    fclose($handle);
    echo \App\Support\Lang::t('x.repeat_password', 'Repeat password: ');
    $handle = fopen('php://stdin', 'r');
    $repeat = trim((string) fgets($handle));
    fclose($handle);

    if ($password !== $repeat) {
        echo \App\Support\Lang::t('x.the_passwords_do_not_match', "The passwords do not match.\n");
        exit(1);
    }
}

try {
    Auth::setPassword($password);
    echo \App\Support\Lang::t('x.admin_password_set', "Admin password set.\n");
    exit(0);
} catch (Throwable $e) {
    echo sprintf(\App\Support\Lang::t('x.error', 'Error: %s'), $e->getMessage()) . "\n";
    exit(1);
}
