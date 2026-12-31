<?php
/**
 * Security management: 2FA, passkeys, password.
 *
 * @var string $notice
 * @var array $recoveryCodes
 * @var int $userId
 * @var bool $viaPasskey
 * @var ?array<string,mixed> $account users only
 * @var ?string $pendingEmail
 * @var ?bool $notifyDevice
 */
use App\Support\Lang;
use App\Security\Csrf;
use App\Security\Passkey;
use App\Security\QrCode;
use App\Security\TwoFactor;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;
?>
<?php if ($notice !== ''): ?>
    <div class="alert ok"><?= Template::e($notice) ?></div>
<?php endif; ?>

<h2><?= Template::e(Lang::t('s.two_factor_authentication', 'Two-factor authentication')) ?></h2>
<div class="card">
    <?php if (TwoFactor::isEnabled($userId) && !TwoFactor::isPending($userId) && (int) (\App\Security\Auth::user()['totp_reset_required'] ?? 0) === 1): ?>
        <p><?= Page::badge(Lang::t('s.setup_required', 'Setup required'), 'warn') ?> <?= Template::e(Lang::t('s.you_are_signed_in_via_emergency_access_pleas', 'You are signed in via emergency access. Please set up 2FA again; old recovery codes are replaced in the process.')) ?></p>
        <form method="post" action="security.php">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="start_2fa">
            <p><button type="submit"><?= Template::e(Lang::t('s.set_up_2fa_again', 'Set up 2FA again')) ?></button></p>
        </form>

    <?php elseif (TwoFactor::isEnabled($userId) && !TwoFactor::isPending($userId)): ?>
        <p><?= Page::badge(Lang::t('s.active', 'active'), 'ok') ?> <?= Template::e(Lang::t('s.signing_in_additionally_requires_a_code_from', 'Signing in additionally requires a code from your authenticator app.')) ?></p>
        <p class="small"><?= Template::e(Lang::t('s.remaining_recovery_codes', 'Remaining recovery codes:')) ?> <strong><?= TwoFactor::recoveryCodesRemaining($userId) ?></strong></p>

        <h3><?= Template::e(Lang::t('s.disable', 'Disable')) ?></h3>
        <form method="post" action="security.php">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="disable_2fa">
            <label><?= Template::e(Lang::t('s.password', 'Password')) ?></label><input type="password" name="password" autocomplete="current-password">
            <label><?= Template::e(Lang::t('s.current_code', 'Current code')) ?></label><input type="text" name="code" inputmode="numeric">
            <p><button type="submit" class="danger"><?= Template::e(Lang::t('s.disable_2fa', 'Disable 2FA')) ?></button></p>
        </form>

    <?php elseif (TwoFactor::isPending($userId)): ?>
        <?php $secret = (string) ($_SESSION['_pending_2fa_secret'] ?? ''); ?>
        <?php $uri = (string) ($_SESSION['_pending_2fa_uri'] ?? ''); ?>
        <p><?= Template::e(Lang::t('s.setup_is_prepared_scan_the_qr_code_with_your', 'Setup is prepared. Scan the QR code with your authenticator app, then enter the code shown.')) ?></p>
        <?php $svg = QrCode::svg($uri); ?>
        <?php if ($svg !== null): ?>
            <div class="qr"><?= $svg ?></div>
        <?php endif; ?>
        <p class="small"><?= Template::e(Lang::t('s.manual_setup_key', 'Manual setup key:')) ?> <span class="mono"><?= htmlspecialchars($secret, ENT_QUOTES) ?></span><br>
            <span class="mono small"><?= htmlspecialchars($uri, ENT_QUOTES) ?></span></p>

        <form method="post" action="security.php">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="confirm_2fa">
            <label><?= Template::e(Lang::t('s.confirmation_code', 'Confirmation code')) ?></label><input type="text" name="code" inputmode="numeric" required>
            <p><button type="submit"><?= Template::e(Lang::t('s.enable', 'Enable')) ?></button></p>
        </form>

        <form method="post" action="security.php">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="cancel_2fa">
            <button type="submit" class="secondary"><?= Template::e(Lang::t('s.cancel', 'Cancel')) ?></button>
        </form>

    <?php else: ?>
        <p><?= Page::badge(Lang::t('s.not_active', 'not active'), 'muted') ?> <?= Template::e(Lang::t('s.second_factor_protects', 'The second factor protects your account and therefore access to the mail it manages.')) ?></p>
        <form method="post" action="security.php">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="start_2fa">
            <p><button type="submit"><?= Template::e(Lang::t('s.set_up_2fa', 'Set up 2FA')) ?></button></p>
        </form>
    <?php endif; ?>

    <?php if ($recoveryCodes !== []): ?>
        <h3><?= Template::e(Lang::t('s.recovery_codes', 'Recovery codes')) ?></h3>
        <p class="small"><?= Template::e(Lang::t('s.please_print_and_keep_them_safe_each_code_ca', 'Please print and keep them safe. Each code can be used once.')) ?></p>
        <pre class="codes"><?= Template::e(implode("\n", $recoveryCodes)) ?></pre>
        <?php
        // The file is only created in the browser (app.js); the server does not store the codes in plain text.
        $file = implode("\r\n", array_merge([
            'Spamfilter – ' . Lang::t('s.recovery_codes', 'Recovery codes'),
            Lang::t('s.user', 'User') . ': ' . (string) (\App\Security\Auth::user()['username'] ?? ''),
            Lang::t('s.created', 'Created') . ': ' . date('Y-m-d H:i'),
            Lang::t('s.each_code_once', 'Each code can be used once.'),
            '',
        ], $recoveryCodes)) . "\r\n";
        ?>
        <p><button type="button" class="secondary" hidden data-download-name="spamfilter-recovery-codes.txt" data-download-text="<?= Template::e($file) ?>"><?= Template::e(Lang::t('s.download_as_text_file', 'Download as text file')) ?></button></p>
    <?php endif; ?>
</div>

<?php if (TwoFactor::isEnabled($userId)): ?>
    <h3><?= Template::e(Lang::t('s.new_recovery_codes', 'New recovery codes')) ?></h3>
    <div class="card">
        <form method="post" action="security.php">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="regenerate_codes">
            <p class="small"><?= Template::e(Lang::t('s.this_invalidates_all_previous_codes', 'This invalidates all previous codes.')) ?></p>
            <button type="submit" class="secondary"><?= Template::e(Lang::t('s.generate_new_codes', 'Generate new codes')) ?></button>
        </form>

    </div>
    <?php endif; ?>

<h2>Passkeys</h2>
<div class="card">
    <?php if (!Passkey::isAvailable()): ?>
        <p class="small"><?= Template::e(Lang::t('s.passkey_support_is_not_available_on_this_ser', 'Passkey support is not available on this server.')) ?></p>
    <?php else: ?>
        <?php $passkeys = Passkey::listCredentials($userId); ?>
        <?php if ($passkeys === []): ?>
            <p class="small"><?= Template::e(Lang::t('s.no_passkeys_registered_yet', 'No passkeys registered yet.')) ?></p>
        <?php else: ?>
            <table>
                <tr><th><?= Template::e(Lang::t('s.label', 'Label')) ?></th><th><?= Template::e(Lang::t('s.registered', 'Registered')) ?></th><th><?= Template::e(Lang::t('s.last_used', 'Last used')) ?></th><th></th></tr>
                <?php foreach ($passkeys as $passkey): ?>
                    <tr>
                        <td><?= htmlspecialchars((string) $passkey['label'], ENT_QUOTES) ?></td>
                        <td><?= Page::dateTime($passkey['created_at']) ?></td>
                        <td><?= Page::dateTime($passkey['last_used_at']) ?></td>
                        <td>
                            <form method="post" class="inline" data-confirm="<?= Template::e(Lang::t('s.really_remove_passkey', 'Really remove passkey?')) ?>">
                                <?= Csrf::field() ?>
                                <input type="hidden" name="action" value="delete_passkey">
                                <input type="hidden" name="passkey_id" value="<?= (int) $passkey['id'] ?>">
                                <button type="submit" class="danger"><?= Template::e(Lang::t('s.remove', 'Remove')) ?></button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
            </table>
        <?php endif; ?>

        <div class="passkey-register" data-passkey-register data-passkey-endpoint="passkey.php" data-passkey-csrf="<?= htmlspecialchars(Csrf::token(), ENT_QUOTES) ?>">
            <label for="passkey_label"><?= Template::e(Lang::t('s.label', 'Label')) ?></label>
            <input type="text" id="passkey_label" name="passkey_label" placeholder="<?= Template::e(Lang::t('s.e_g_laptop_or_smartphone', 'e.g. laptop or smartphone')) ?>" maxlength="255">
            <p><button type="button" data-passkey-register-button><?= Template::e(Lang::t('s.register_passkey', 'Register passkey')) ?></button></p>
            <p class="small" data-passkey-status role="status"></p>
        </div>
    <?php endif; ?>
</div>

<h2><?= Template::e(Lang::t('s.password', 'Password')) ?></h2>
<div class="card">
    <form method="post" action="security.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="change_password">
        <?php if (!$viaPasskey): ?>
        <label><?= Template::e(Lang::t('u.current_password', 'Current password')) ?></label><input type="password" name="current_password" autocomplete="current-password" required>
        <?php endif; ?>
        <label><?= Template::e(Lang::t('s.new_password_at_least_12_characters', 'New password (at least 12 characters)')) ?></label><input type="password" name="new_password" autocomplete="new-password" required>
        <p><button type="submit"><?= Template::e(Lang::t('s.change_password', 'Change password')) ?></button></p>
    </form>
</div>

<?php if ($notifyDevice !== null): ?>
<h2><?= Template::e(Lang::t('u.notices', 'Notifications')) ?></h2>
<div class="card">
    <form method="post" action="security.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="save_notices">
        <label><input type="checkbox" name="notify_new_device" value="1"<?= $notifyDevice ? ' checked' : '' ?>> <?= Template::e(Lang::t('u.notify_new_device', 'Send me an email when someone signs in from a new device')) ?></label>
        <p class="small"><?= Template::e(Lang::t('u.notify_hint', 'Warnings about failed sign-in attempts are always sent. Emails only go to a confirmed address.')) ?></p>
        <p><button type="submit" class="secondary"><?= Template::e(Lang::t('u.save', 'Save')) ?></button></p>
    </form>
</div>
<?php endif; ?>

<?php if ($account !== null): ?>
<h2><?= Lang::t('u.email_title', 'Email address for reports') ?></h2>
<div class="card">
    <?php if ($account['email_verified_at'] !== null): ?>
        <p><?= Page::badge(Lang::t('u.confirmed', 'confirmed'), 'ok') ?> <?= Template::e($account['email']) ?></p>
    <?php else: ?>
        <p><?= Page::badge(Lang::t('u.unconfirmed', 'not confirmed'), 'warn') ?> <?= Template::e(Lang::t('u.email_why', 'Daily reports and test mails are only sent to a confirmed address.')) ?></p>
    <?php endif; ?>
    <form method="post" action="security.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="email_send_code">
        <label for="email"><?= Lang::t('u.email', 'Email address') ?></label>
        <input type="email" id="email" name="email" maxlength="190" value="<?= Template::e($pendingEmail ?? $account['email']) ?>" required>
        <p><button type="submit" class="secondary"><?= Lang::t('u.send_code', 'Send confirmation code') ?></button></p>
    </form>
    <?php if ($pendingEmail !== null): ?>
        <form method="post" action="security.php">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="email_confirm">
            <label for="email_code"><?= Lang::t('s.confirmation_code', 'Confirmation code') ?></label>
            <input type="text" id="email_code" name="email_code" inputmode="numeric" autocomplete="one-time-code" required>
            <p><button type="submit"><?= Lang::t('u.confirm', 'Confirm') ?></button></p>
        </form>
    <?php endif; ?>
</div>
<?php endif; ?>
