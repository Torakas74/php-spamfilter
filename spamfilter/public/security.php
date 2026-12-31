<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Security\Auth;
use App\Security\Csrf;
use App\Security\EmailVerification;
use App\Security\Users;
use App\Security\TwoFactor;
use App\Security\Passkey;
use App\Security\QrCode;
use App\Support\Audit;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;

Page::requireLogin();
$userId = Auth::userId();

$notice = '';
$recoveryCodes = [];

if (Request::isPost()) {
    if (!Csrf::checkRequest()) {
        Request::flash('error', \App\Support\Lang::t('x.the_form_has_expired_please_try_again', 'The form has expired. Please try again.'));
        Request::redirect('security.php');
    }

    $action = (string) Request::post('action', '');

    // While the second factor is missing, the other actions are locked.
    if (Auth::mustSetupSecondFactor() && !in_array($action, ['start_2fa', 'confirm_2fa', 'cancel_2fa'], true)) {
        Request::flash('warn', \App\Support\Lang::t('u.setup_second_factor', 'Please set up a second factor first (authenticator app or passkey).'));
        Request::redirect('security.php');
    }

    if ($action === 'start_2fa') {
        $data = TwoFactor::startSetup($userId);
        $recoveryCodes = $data['recovery_codes'];
        $_SESSION['_pending_2fa_uri'] = $data['uri'];
        $_SESSION['_pending_2fa_secret'] = $data['secret'];
        Audit::log('totp.setup_started', 'user', (string) $userId);
        $notice = \App\Support\Lang::t('x.scan_the_qr_code_and_confirm_with_a_code', 'Scan the QR code and confirm with a code.');
    }

    if ($action === 'confirm_2fa') {
        if (TwoFactor::confirmSetup($userId, (string) Request::post('code', ''))) {
            unset($_SESSION['_pending_2fa_uri'], $_SESSION['_pending_2fa_secret']);
            Audit::log('totp.enabled', 'user', (string) $userId);
            Request::flash('ok', \App\Support\Lang::t('x.two_factor_authentication_is_now_active', 'Two-factor authentication is now active.'));
            Request::redirect('security.php');
        }
        $notice = \App\Support\Lang::t('x.the_code_was_invalid_please_try_again', 'The code was invalid. Please try again.');
    }

    if ($action === 'cancel_2fa') {
        TwoFactor::cancelSetup($userId);
        Request::flash('warn', \App\Support\Lang::t('x.setup_cancelled', 'Setup cancelled.'));
        Request::redirect('security.php');
    }

    if ($action === 'disable_2fa') {
        if (Passkey::count($userId) === 0) {
            Request::flash('error', \App\Support\Lang::t('u.last_factor', 'This is your only second factor. Set up another one first.'));
            Request::redirect('security.php');
        }
        $ok = TwoFactor::disable($userId, (string) Request::post('password', ''), (string) Request::post('code', ''));
        if ($ok) {
            Audit::log('totp.disabled', 'user', (string) $userId);
        }
        Request::flash($ok ? 'ok' : 'error', $ok ? \App\Support\Lang::t('x.2fa_disabled', 'Two-factor authentication disabled.') : \App\Support\Lang::t('x.password_or_code_was_wrong', 'Password or code was wrong.'));
        Request::redirect('security.php');
    }

    if ($action === 'regenerate_codes') {
        $recoveryCodes = TwoFactor::regenerateRecoveryCodes($userId);
        Audit::log('totp.recovery_regenerated', 'user', (string) $userId);
        $notice = \App\Support\Lang::t('x.new_recovery_codes_generated_please_print_th', 'New recovery codes generated. Please print them now.');
    }

    if ($action === 'save_notices') {
        $on = Request::post('notify_new_device', '') !== '';
        \App\Config\UserSettings::set($userId, 'notify.new_device', $on ? null : '0');
        Audit::log('user.notices_changed', 'user', (string) $userId, ['new_device' => $on]);
        Request::flash('ok', \App\Support\Lang::t('x.settings_saved', 'Settings saved.'));
        Request::redirect('security.php');
    }

    if ($action === 'delete_passkey') {
        if (!TwoFactor::isEnabled($userId) && Passkey::count($userId) <= 1) {
            Request::flash('error', \App\Support\Lang::t('u.last_factor', 'This is your only second factor. Set up another one first.'));
        } elseif (Passkey::deleteCredential($userId, Request::postInt('passkey_id', 0))) {
            Audit::log('passkey.deleted', 'user', (string) $userId);
            Request::flash('ok', \App\Support\Lang::t('u.passkey_removed', 'Passkey removed.'));
        }
        Request::redirect('security.php');
    }

    if ($action === 'email_send_code' && !Auth::isAdmin()) {
        $error = EmailVerification::request($userId, trim((string) Request::post('email', '')));
        Request::flash($error === null ? 'ok' : 'error', $error ?? \App\Support\Lang::t('x.the_confirmation_code_has_been_sent', 'The confirmation code has been sent.'));
        Request::redirect('security.php');
    }

    if ($action === 'email_confirm' && !Auth::isAdmin()) {
        if (EmailVerification::confirm($userId, (string) Request::post('email_code', ''))) {
            Audit::log('user.email_verified', 'user', (string) $userId);
            Request::flash('ok', \App\Support\Lang::t('u.email_confirmed', 'Your email address is confirmed.'));
        } else {
            Request::flash('error', \App\Support\Lang::t('x.the_code_is_wrong_or_has_expired', 'The code is wrong or has expired.'));
        }
        Request::redirect('security.php');
    }

    if ($action === 'change_password') {
        if (!Auth::viaPasskey() && !password_verify((string) Request::post('current_password', ''), (string) (Auth::user()['password_hash'] ?? ''))) {
            Request::flash('error', \App\Support\Lang::t('x.wrong_password', 'Wrong password.'));
        } else {
            try {
                Users::setPassword($userId, (string) Request::post('new_password', ''));
                Auth::keepSession();
                Users::deleteTokens($userId);
                Audit::log('password.changed', 'user', (string) $userId);
                Request::flash('ok', \App\Support\Lang::t('u.password_changed', 'Password changed.'));
            } catch (\InvalidArgumentException $e) {
                Request::flash('error', $e->getMessage());
            }
        }
        Request::redirect('security.php');
    }
}

Page::render(\App\Support\Lang::t('x.security', 'Security'), Template::render('security', [
    'notice'      => $notice,
    'recoveryCodes' => $recoveryCodes,
    'userId'      => $userId,
    'viaPasskey'  => Auth::viaPasskey(),
    // null hides the card while the second factor is still missing.
    'notifyDevice' => Auth::mustSetupSecondFactor() ? null : (\App\Config\UserSettings::all($userId)['notify.new_device'] ?? '1') !== '0',
    // The admin's address is maintained in the settings.
    'account'     => Auth::isAdmin() || Auth::mustSetupSecondFactor() ? null : Auth::user(),
    'pendingEmail' => EmailVerification::pending($userId),
]));
