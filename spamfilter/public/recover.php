<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Security\AccountRecovery;
use App\Security\Auth;
use App\Security\Csrf;
use App\Support\Lang;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;

Auth::startSession();

$error = '';
$sent = false;
$request = null;

if (Request::isPost()) {
    if (!Csrf::checkRequest()) {
        $error = Lang::t('x.the_form_has_expired_please_try_again', 'The form has expired. Please try again.');
    } else {
        $sent = true;
        $request = [(string) Request::post('username', ''), (string) Request::post('purpose', ''), Request::ip()];
    }
}

Page::renderNeutral(Lang::t('u.lost_access', 'Lost access?'), Template::render('recover', [
    'error' => $error,
    'sent'  => $sent,
]));

// Respond first, then send: this way the response time does not reveal whether the account exists.
if ($request !== null) {
    session_write_close();
    if (function_exists('fastcgi_finish_request')) {
        fastcgi_finish_request();
    }
    AccountRecovery::request(...$request);
}
