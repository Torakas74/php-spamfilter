#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Emergency reset of two-factor authentication (shell only).
 *
 * Usage:  php bin/reset-2fa.php --force [username]
 *
 * Removes TOTP, passkeys and recovery codes. At the next sign-in a new second
 * factor has to be set up.
 */

require __DIR__ . '/../src/bootstrap.php';

use App\Security\Users;
use App\Support\Audit;
use App\Support\Logger;

Logger::channel('setup');

if (!in_array('--force', $argv, true)) {
    echo \App\Support\Lang::t('x.this_command_disables_2fa_and_deletes_all_re', "This command disables 2FA and deletes all recovery codes.\n");
    echo \App\Support\Lang::t('x.confirm_with_force', "Confirm with --force.\n");
    exit(1);
}

// Optionally a user name, otherwise the admin.
$names = array_values(array_filter(array_slice($argv, 1), static fn (string $a): bool => $a !== '--force'));
$user = $names === [] ? Users::admin() : Users::findByName($names[0]);
if ($user === null) {
    echo \App\Support\Lang::t('u.unknown_user', 'Unknown user.') . "\n";
    exit(1);
}
Users::resetSecondFactor((int) $user['id']);
\App\Security\AccountRecovery::notify((int) $user['id'], 'factor');

Audit::log('totp.reset_via_cli', 'user', (string) $user['id'], ['source' => 'cli']);

echo \App\Support\Lang::t('x.2fa_has_been_disabled_signing_in_now_only_re', "2FA has been disabled. Signing in now only requires the password again.\n");
exit(0);
