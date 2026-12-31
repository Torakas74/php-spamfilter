<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Config\Config;
use App\Security\Auth;
use App\Security\Csrf;
use App\Security\Passkey;
use App\Security\RateLimiter;
use App\Support\Audit;
use App\Support\Logger;
use App\Support\Request;

Auth::startSession();

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

$respond = static function (int $status, array $payload): never {
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
};

if (!Request::isPost()) {
    $respond(405, ['ok' => false, 'error' => \App\Support\Lang::t('x.method_not_allowed', 'Method not allowed.')]);
}

if (!Csrf::checkRequest()) {
    $respond(403, ['ok' => false, 'error' => \App\Support\Lang::t('x.the_form_has_expired_please_reload_the_page', 'The form has expired. Please reload the page.')]);
}

$action = (string) Request::post('action', '');
$debug = Config::bool('APP_DEBUG', false);

if (!Passkey::isAvailable()) {
    $respond(503, ['ok' => false, 'error' => \App\Support\Lang::t('x.passkey_support_is_not_available', 'Passkey support is not available.')]);
}

try {
    if ($action === 'login_options') {
        if (!Passkey::hasCredentials()) {
            $respond(400, ['ok' => false, 'error' => \App\Support\Lang::t('x.no_passkey_registered', 'No passkey registered.')]);
        }
        $passkey = new Passkey();
        $user = \App\Security\Users::findByLogin((string) Request::post('username', ''));
        $options = $passkey->getRequestOptions((int) ($user['id'] ?? 0));
        $respond(200, ['ok' => true, 'options' => $passkey->optionsToArray($options)]);
    }

    if ($action === 'login_verify') {
        $ip = Request::ip();
        if (RateLimiter::tooMany('login', $ip, RateLimiter::MAX_LOGIN)) {
            $respond(429, ['ok' => false, 'error' => \App\Support\Lang::t('x.too_many_attempts_please_wait_15_minutes', 'Too many attempts. Please wait 15 minutes.')]);
        }
        $credential = json_decode((string) Request::post('credential', ''), true);
        if (!is_array($credential)) {
            $respond(400, ['ok' => false, 'error' => \App\Support\Lang::t('x.invalid_passkey_response', 'Invalid passkey response.')]);
        }
        $passkey = new Passkey();
        $result = $passkey->verifyAssertion($credential);
        Auth::completePasskeyLogin($result['user_id']);
        Audit::log('passkey.login', 'user', (string) $result['user_id']);
        $respond(200, ['ok' => true, 'redirect' => Request::url('index.php')]);
    }

    if ($action === 'register_options' || $action === 'register_verify') {
        if (!Auth::isAuthenticated()) {
            $respond(401, ['ok' => false, 'error' => \App\Support\Lang::t('x.please_sign_in', 'Please sign in.')]);
        }
        $passkey = new Passkey();
        if ($action === 'register_options') {
            $options = $passkey->getCreationOptions(Auth::userId());
            $respond(200, ['ok' => true, 'options' => $passkey->optionsToArray($options)]);
        }
        $credential = json_decode((string) Request::post('credential', ''), true);
        if (!is_array($credential)) {
            $respond(400, ['ok' => false, 'error' => \App\Support\Lang::t('x.invalid_passkey_response', 'Invalid passkey response.')]);
        }
        $label = (string) Request::post('label', '');
        $result = $passkey->verifyRegistration(Auth::userId(), $credential, $label);
        // A new passkey also satisfies the new setup after emergency access.
        \App\Config\Database::execute('UPDATE `users` SET `totp_reset_required` = 0 WHERE `id` = ?', [Auth::userId()]);
        Audit::log('passkey.registered', 'user', (string) Auth::userId(), ['label' => $result['label']]);
        $respond(200, ['ok' => true, 'id' => $result['id'], 'label' => $result['label']]);
    }

    $respond(400, ['ok' => false, 'error' => \App\Support\Lang::t('x.unknown_action', 'Unknown action.')]);
} catch (\Throwable $e) {
    Logger::error('log.passkey_error', ['error' => $e->getMessage(), 'action' => $action, 'type' => $e::class]);
    if ($action === 'login_verify') {
        RateLimiter::record('login', Request::ip(), false);
    }
    $respond(400, [
        'ok' => false,
        'error' => $debug ? $e->getMessage() : \App\Support\Lang::t('x.passkey_operation_failed', 'Passkey operation failed.'),
    ]);
}
