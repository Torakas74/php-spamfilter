<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Security\Auth;
use App\Security\Csrf;
use App\Security\Passkey;
use App\Security\Recovery;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;

Auth::startSession();

$error = '';
$step = 'password';
$pending = isset($_SESSION['2fa_pending']) && is_array($_SESSION['2fa_pending']);
$username = (string) Request::post('username', '');
$emergencyToken = (string) (Request::get('emergency', '') ?: Request::post('emergency', ''));
if (preg_match('/^[a-f0-9]{64}$/', $emergencyToken) !== 1) {
    $emergencyToken = '';
}

if (Auth::isAuthenticated()) {
    Request::redirect('index.php');
}

if (Request::isPost()) {
    if (!Csrf::checkRequest()) {
        $error = \App\Support\Lang::t('x.the_form_has_expired_please_try_again', 'The form has expired. Please try again.');
    } else {
        $action = (string) Request::post('action', '');

        if ($action === 'login') {
            $result = Auth::attempt($username, (string) Request::post('password', ''));
            if ($result['ok'] && !$result['need_2fa'] && !$result['need_passkey']) {
                Request::redirect('index.php');
            }
            if ($result['ok']) {
                $step = $result['need_passkey'] ? 'passkey' : 'totp';
            } else {
                $error = $result['error'];
            }
        } elseif ($action === 'totp') {
            $result = Auth::verifySecondFactor((string) Request::post('code', ''));
            if ($result['ok']) {
                Request::redirect('index.php');
            }
            $error = $result['error'];
            $step = 'totp';
        } elseif ($action === 'emergency_login') {
            $result = Auth::emergencyLogin((string) Request::post('password', ''), $emergencyToken);
            if ($result['ok']) {
                Request::redirect('security.php');
            }
            $error = $result['error'];
        } elseif ($action === 'emergency') {
            $result = Recovery::request(Request::ip());
            $error = $result['ok'] ? '' : $result['message'];
            if ($result['ok']) {
                $error = \App\Support\Lang::t('x.emergency_access_has_been_requested_it_will', 'Emergency access has been requested. It will be unlocked by email after 20 minutes.');
                if (Recovery::isCronOverdue()) {
                    $error .= ' ' . \App\Support\Lang::t('u.emergency_no_cron', 'Warning: the cron job has not run for more than 15 minutes. Without it the emergency email is not sent. Set it up or check it at your web host.');
                }
            }
        }
    }
} elseif ($pending) {
    $step = 'totp';
}
if ($emergencyToken !== '') {
    $step = 'emergency';
}

Page::renderNeutral(\App\Support\Lang::t('x.sign_in_2', 'Sign in'), Template::render('login', [
    'error'         => $error,
    'step'          => $step,
    'emergencyToken' => $emergencyToken,
    'username'      => $username,
]));
