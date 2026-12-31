<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Security\AccountRecovery;
use App\Security\Auth;
use App\Security\Csrf;
use App\Security\RateLimiter;
use App\Security\TwoFactor;
use App\Security\Users;
use App\Support\Audit;
use App\Support\Lang;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;

// Access link: invitation from the admin or requested oneself. Valid once.
Auth::startSession();

$token = (string) (Request::post('token', '') ?: Request::get('token', ''));
$user = Users::findByToken($token);
$purpose = (string) ($user['purpose'] ?? 'invite');
$error = '';

if ($user !== null && Request::isPost()) {
    $id = (int) $user['id'];
    $password = (string) Request::post('password', '');
    $limited = RateLimiter::tooMany('second_factor', 'u:' . $id, RateLimiter::MAX_SECOND_FACTOR)
        || RateLimiter::tooMany('second_factor', Request::ip(), RateLimiter::MAX_SECOND_FACTOR);
    $wrong = static function (string $message) use ($id): string {
        RateLimiter::record('second_factor', 'u:' . $id, false);
        RateLimiter::record('second_factor', Request::ip(), false);

        return $message;
    };

    if (!Csrf::checkRequest()) {
        $error = Lang::t('x.the_form_has_expired_please_try_again', 'The form has expired. Please try again.');
    } elseif ($purpose !== 'invite' && $limited) {
        $error = Lang::t('x.too_many_attempts_please_wait_15_minutes', 'Too many attempts. Please wait 15 minutes.');
    } elseif ($purpose === 'factor') {
        // Reset the second factor: the password is the proof.
        if (!password_verify($password, (string) $user['password_hash'])) {
            $error = $wrong(Lang::t('x.wrong_password', 'Wrong password.'));
        } elseif (Users::consumeInvite($token)) {
            Users::resetSecondFactor($id);
            Users::deleteTokens($id);
            Audit::log('user.reset_second_factor', 'user', (string) $id, ['by' => 'link']);
            Auth::logout();
            Auth::startSession();
            Auth::establishSession($id, false);
            AccountRecovery::notify($id, 'factor');
            Request::redirect('security.php');
        }
    } elseif (strlen($password) < Users::MIN_PASSWORD) {
        $error = Lang::t('x.the_password_must_be_at_least_12_characters', 'The password must be at least 12 characters long.');
    } elseif ($password !== (string) Request::post('password_repeat', '')) {
        $error = Lang::t('u.passwords_differ', 'The passwords do not match.');
    } elseif ($purpose === 'password'
        && !TwoFactor::verifyCode($id, trim((string) Request::post('code', '')))
        && !TwoFactor::useRecoveryCode($id, trim((string) Request::post('code', '')))) {
        // New password: the second factor is the proof.
        $error = $wrong(Lang::t('x.invalid_code', 'Invalid code.'));
    } elseif (Users::consumeInvite($token)) {
        $hadPassword = $user['password_hash'] !== '';
        Users::setPassword($id, $password);
        if ((int) $user['reset_factor'] === 1) {
            Users::resetSecondFactor($id);
            Audit::log('user.reset_second_factor', 'user', (string) $id, ['by' => 'link']);
        }
        // If the link arrived by mail at the stored address, that address is thereby confirmed.
        if ((string) $user['sent_to'] !== '' && $user['sent_to'] === $user['email']) {
            Users::setVerifiedEmail($id, (string) $user['email']);
        }
        Users::deleteTokens($id);
        Audit::log('user.password_set', 'user', (string) $id);
        if ($hadPassword) {
            AccountRecovery::notify($id, (int) $user['reset_factor'] === 1 ? 'factor' : 'password');
        }
        Auth::logout();
        Auth::startSession();
        // With an existing second factor the way leads through the normal sign-in,
        // otherwise the link alone would replace the second factor.
        if (Auth::hasSecondFactor($id)) {
            Request::flash('ok', Lang::t('u.password_set_sign_in', 'Password saved. Please sign in now.'));
            Request::redirect('login.php');
        }
        Auth::establishSession($id, false);
        Request::redirect('security.php');
    }
}

Page::renderNeutral(Lang::t('u.set_password', 'Set password'), Template::render('invite', [
    'user'    => $user,
    'token'   => $token,
    'purpose' => $purpose,
    'error'   => $error,
]));
