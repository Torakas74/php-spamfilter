<?php

declare(strict_types=1);

namespace App\Security;

use App\Config\Config;
use App\Config\Database;
use App\Support\Logger;
use App\Support\Request;

/**
 * Admin sign-in. Exactly one admin account, password hash in `settings`.
 *
 * Flow: password → (optional) second factor → signed-in session.
 */
final class Auth
{
    private const SESSION_KEY    = 'auth';
    private const PENDING_KEY    = '2fa_pending';
    private const IDLE_TIMEOUT   = 1800;   // 30 minutes
    private const ABSOLUTE_TIMEOUT = 28800; // 8 hours
    private const PENDING_TIMEOUT = 300;   // 5 minutes for step 2

    public static function startSession(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }

        $https = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== '' && $_SERVER['HTTPS'] !== 'off';

        session_name('spfsid');
        session_set_cookie_params([
            'lifetime' => 0,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $https,
            'httponly' => true,
            'samesite' => 'Strict',
        ]);
        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        ini_set('session.cookie_httponly', '1');
        session_start();
    }

    public static function isAuthenticated(): bool
    {
        return self::user() !== null;
    }

    /**
     * The signed-in user, checked afresh on every call: locking and deleting thereby
     * take effect immediately.
     *
     * @return array<string,mixed>|null
     */
    public static function user(): ?array
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            return null;
        }
        $data = $_SESSION[self::SESSION_KEY] ?? null;
        if (!is_array($data)) {
            return null;
        }

        $last = (int) ($data['last_activity'] ?? 0);
        $started = (int) ($data['started_at'] ?? 0);

        if (($last > 0 && (time() - $last) > self::IDLE_TIMEOUT) || ($started > 0 && (time() - $started) > self::ABSOLUTE_TIMEOUT)) {
            self::logout();

            return null;
        }

        $user = Users::find((int) ($data['user_id'] ?? 0));
        // A new password ends all other sessions.
        if ($user === null || (int) $user['active'] !== 1 || ($data['password'] ?? '') !== self::passwordMark($user)) {
            self::logout();

            return null;
        }
        $_SESSION[self::SESSION_KEY]['last_activity'] = time();

        return $user;
    }

    /** @param array<string,mixed> $user */
    private static function passwordMark(array $user): string
    {
        return substr(hash('sha256', (string) $user['password_hash']), 0, 16);
    }

    /** After changing one's own password: this session stays. */
    public static function keepSession(): void
    {
        $user = Users::find((int) ($_SESSION[self::SESSION_KEY]['user_id'] ?? 0));
        if ($user !== null) {
            session_regenerate_id(true);
            $_SESSION[self::SESSION_KEY]['password'] = self::passwordMark($user);
        }
    }

    /** Was this session signed in with a passkey? Then a new password does not need the old one. */
    public static function viaPasskey(): bool
    {
        return self::user() !== null && !empty($_SESSION[self::SESSION_KEY]['passkey']);
    }

    public static function userId(): int
    {
        return (int) (self::user()['id'] ?? 0);
    }

    public static function isAdmin(): bool
    {
        return (self::user()['role'] ?? '') === 'admin';
    }

    /** Name for the audit log; without a sign-in, the route of origin. */
    public static function actor(): string
    {
        if (PHP_SAPI === 'cli') {
            return 'cli';
        }

        return (string) (self::user()['username'] ?? 'anonym');
    }

    /** A second factor is mandatory: TOTP or at least one passkey. */
    public static function hasSecondFactor(int $userId): bool
    {
        return TwoFactor::isEnabled($userId) || Passkey::count($userId) > 0;
    }

    /** Does a second factor have to be set up (again) before anything else? */
    public static function mustSetupSecondFactor(): bool
    {
        $user = self::user();

        return $user !== null
            && ((int) $user['totp_reset_required'] === 1 || !self::hasSecondFactor((int) $user['id']));
    }

    public static function requireLogin(): void
    {
        self::startSession();
        if (!self::isAuthenticated()) {
            Request::flash('warn', \App\Support\Lang::t('x.please_sign_in', 'Please sign in.'));
            Request::redirect('login.php');
        }
    }

    /** Notice about a sign-in from an unknown device, sent after the response. */
    private static function reportNewDevice(int $userId, string $ip, string $device): void
    {
        register_shutdown_function(static function () use ($userId, $ip, $device): void {
            session_write_close();
            if (function_exists('fastcgi_finish_request')) {
                fastcgi_finish_request();
            }
            AccountRecovery::newDevice($userId, $device, $ip);
        });
    }

    /**
     * Warns user and admin about repeated failed attempts, per account and kind at
     * most every 24 hours. $kind: 'password' or 'factor'.
     */
    private static function reportAttack(string $kind, string $action, string $account, int $userId, string $ip): void
    {
        $notice = $kind === 'factor' ? 'factor_notice' : 'lock_notice';
        if (RateLimiter::count($action, $account) < RateLimiter::MAX_LOGIN || RateLimiter::count($notice, $account, 24 * 60) > 0) {
            return;
        }
        RateLimiter::record($notice, $account, true);
        // Send only after the response: the duration shall not reveal that the account exists.
        register_shutdown_function(static function () use ($kind, $userId, $ip): void {
            session_write_close();
            if (function_exists('fastcgi_finish_request')) {
                fastcgi_finish_request();
            }
            AccountRecovery::attack($kind, $userId, $ip);
        });
    }

    /**
     * Step 1: check name and password.
     *
     * @return array{ok:bool,need_2fa:bool,need_passkey:bool,error:string}
     */
    public static function attempt(string $username, string $password): array
    {
        self::startSession();
        $ip = Request::ip();
        // Additionally count per account, so that distributed guessing does not stay unlimited.
        // Name and email address count towards the same account.
        $user = Users::findByLogin($username);
        $account = 'u:' . substr(sha1((string) ($user['username'] ?? Users::normalizeName($username))), 0, 30);
        $fail = static fn (string $error): array => ['ok' => false, 'need_2fa' => false, 'need_passkey' => false, 'error' => $error];

        if (RateLimiter::tooMany('login', $ip, RateLimiter::MAX_LOGIN)
            || RateLimiter::tooMany('login_account', $account, RateLimiter::MAX_ACCOUNT)) {
            return $fail(\App\Support\Lang::t('x.too_many_attempts_please_wait_15_minutes', 'Too many attempts. Please wait 15 minutes.'));
        }

        if (Users::admin() === null) {
            return $fail(\App\Support\Lang::t('x.no_admin_password_has_been_set_yet_bin_init', 'No admin password has been set yet (bin/init-admin.php).'));
        }

        $hash = (string) ($user['password_hash'] ?? '');
        // Compute even without a matching account, so that the response time reveals no names.
        $valid = password_verify($password, $hash !== '' ? $hash : self::dummyHash());

        if (!$valid || $hash === '' || (int) ($user['active'] ?? 0) !== 1) {
            RateLimiter::record('login', $ip, false);
            RateLimiter::record('login_account', $account, false);
            Logger::warning('log.login_failed', ['ip' => $ip]);
            if ($user !== null) {
                self::reportAttack('password', 'login_account', $account, (int) $user['id'], $ip);
            }

            return $fail(\App\Support\Lang::t('u.wrong_credentials', 'Wrong user name or password.'));
        }

        $id = (int) $user['id'];
        if (password_needs_rehash($hash, PASSWORD_ARGON2ID)) {
            Users::storePasswordHash($id, password_hash($password, PASSWORD_ARGON2ID));
        }

        RateLimiter::clear('login', $ip);
        RateLimiter::clear('login_account', $account);

        if (TwoFactor::isEnabled($id)) {
            $_SESSION[self::PENDING_KEY] = ['started_at' => time(), 'ip' => $ip, 'user_id' => $id];

            return ['ok' => true, 'need_2fa' => true, 'need_passkey' => false, 'error' => ''];
        }

        // Only a passkey set up: the password alone is not enough.
        if (Passkey::count($id) > 0) {
            return ['ok' => true, 'need_2fa' => false, 'need_passkey' => true, 'error' => ''];
        }

        self::establishSession($id);

        return ['ok' => true, 'need_2fa' => false, 'need_passkey' => false, 'error' => ''];
    }

    private static function dummyHash(): string
    {
        static $hash = null;

        return $hash ??= password_hash(random_bytes(16), PASSWORD_ARGON2ID);
    }

    /**
     * Step 2: second factor (TOTP, recovery code or device).
     *
     * @return array{ok:bool,error:string}
     */
    public static function verifySecondFactor(string $code): array
    {
        self::startSession();
        $pending = $_SESSION[self::PENDING_KEY] ?? null;
        if (!is_array($pending)) {
            return ['ok' => false, 'error' => \App\Support\Lang::t('x.please_enter_the_password_first', 'Please enter the password first.')];
        }
        if ((time() - (int) ($pending['started_at'] ?? 0)) > self::PENDING_TIMEOUT) {
            unset($_SESSION[self::PENDING_KEY]);

            return ['ok' => false, 'error' => \App\Support\Lang::t('x.the_sign_in_has_expired_please_start_again', 'The sign-in has expired. Please start again.')];
        }

        $ip = Request::ip();
        $id = (int) ($pending['user_id'] ?? 0);
        // Additionally per account: otherwise the code could be guessed from many addresses.
        $account = 'u:' . $id;
        if (RateLimiter::tooMany('second_factor', $ip, RateLimiter::MAX_SECOND_FACTOR)
            || RateLimiter::tooMany('second_account', $account, RateLimiter::MAX_ACCOUNT)) {
            return ['ok' => false, 'error' => \App\Support\Lang::t('x.too_many_attempts_please_wait_15_minutes', 'Too many attempts. Please wait 15 minutes.')];
        }

        $code = trim($code);
        if ($code === '') {
            return ['ok' => false, 'error' => \App\Support\Lang::t('x.please_enter_the_code', 'Please enter the code.')];
        }

        if (TwoFactor::verifyCode($id, $code) || TwoFactor::useRecoveryCode($id, $code)) {
            RateLimiter::clear('second_factor', $ip);
            RateLimiter::clear('second_account', $account);
            unset($_SESSION[self::PENDING_KEY]);
            self::establishSession($id);

            return ['ok' => true, 'error' => ''];
        }

        RateLimiter::record('second_factor', $ip, false);
        RateLimiter::record('second_account', $account, false);
        self::reportAttack('factor', 'second_account', $account, $id, $ip);

        return ['ok' => false, 'error' => \App\Support\Lang::t('x.invalid_code', 'Invalid code.')];
    }

    /**
     * Completes the sign-in after a successful passkey check.
     */
    public static function completePasskeyLogin(int $userId): void
    {
        self::startSession();
        if ((int) (Users::find($userId)['active'] ?? 0) !== 1) {
            throw new \RuntimeException(\App\Support\Lang::t('u.account_disabled', 'This account is disabled.'));
        }
        unset($_SESSION[self::PENDING_KEY]);
        RateLimiter::clear('login', Request::ip());
        self::establishSession($userId);
        $_SESSION[self::SESSION_KEY]['passkey'] = true;
    }

    /**
     * Emergency access: replaces only the second factor. Requires the password AND
     * the one-time token sent by email; afterwards 2FA has to be set up again.
     *
     * @return array{ok:bool,error:string}
     */
    public static function emergencyLogin(string $password, string $token): array
    {
        self::startSession();
        $ip = Request::ip();
        if (RateLimiter::tooMany('login', $ip, RateLimiter::MAX_LOGIN)) {
            return ['ok' => false, 'error' => \App\Support\Lang::t('x.too_many_attempts_please_wait_15_minutes', 'Too many attempts. Please wait 15 minutes.')];
        }

        // Emergency access exists for the admin only.
        $admin = Users::admin();
        $hash = (string) ($admin['password_hash'] ?? '');
        if ($admin === null || $hash === '' || !password_verify($password, $hash)) {
            RateLimiter::record('login', $ip, false);

            return ['ok' => false, 'error' => \App\Support\Lang::t('x.wrong_password', 'Wrong password.')];
        }

        $result = Recovery::consumeToken($token);
        if (!$result['ok']) {
            RateLimiter::record('login', $ip, false);

            return ['ok' => false, 'error' => $result['message']];
        }

        RateLimiter::clear('login', $ip);
        unset($_SESSION[self::PENDING_KEY]);
        self::establishSession((int) $admin['id']);
        // On the account instead of in the session: signing out must not lift the obligation.
        Database::execute('UPDATE `users` SET `totp_reset_required` = ? WHERE `id` = ?', [self::hasSecondFactor((int) $admin['id']) ? 1 : 0, (int) $admin['id']]);
        \App\Support\Audit::log('emergency.login', 'admin');

        return ['ok' => true, 'error' => ''];
    }

    public static function logout(): void
    {
        self::startSession();
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name() ?: 'spfsid', '', [
                'expires'  => time() - 42000,
                'path'     => $params['path'],
                'domain'   => $params['domain'],
                'secure'   => $params['secure'],
                'httponly' => $params['httponly'],
                'samesite' => $params['samesite'] ?? 'Strict',
            ]);
        }
        session_destroy();
    }

    public static function passwordSet(): bool
    {
        return (string) (Users::admin()['password_hash'] ?? '') !== '';
    }

    /** Sets the admin password (command line, tests) and creates the admin if needed. */
    public static function setPassword(string $password): void
    {
        $admin = Users::admin();
        if ($admin === null) {
            if (strlen($password) < Users::MIN_PASSWORD) {
                throw new \InvalidArgumentException(\App\Support\Lang::t('x.the_password_must_be_at_least_12_characters', 'The password must be at least 12 characters long.'));
            }
            Users::create('admin', '', 'admin', password_hash($password, PASSWORD_ARGON2ID));

            return;
        }
        Users::setPassword((int) $admin['id'], $password);
    }

    public static function establishSession(int $userId, bool $announce = true): void
    {
        self::startSession();
        session_regenerate_id(true);
        $_SESSION[self::SESSION_KEY] = [
            'user_id'       => $userId,
            'password'      => self::passwordMark(Users::find($userId) ?? ['password_hash' => '']),
            'started_at'    => time(),
            'last_activity' => time(),
            'ip'            => Request::ip(),
            'app_base'      => Config::baseUrl(),
        ];
        // At the very first sign-in there is nothing to compare with yet.
        $returning = (Users::find($userId)['last_login_at'] ?? null) !== null;
        Database::execute('UPDATE `users` SET `last_login_at` = NOW() WHERE `id` = ?', [$userId]);
        // The browser is remembered even if the mail is switched off.
        if (KnownDevice::remember($userId) && $returning && $announce
            && (\App\Config\UserSettings::all($userId)['notify.new_device'] ?? '1') !== '0') {
            self::reportNewDevice($userId, Request::ip(), KnownDevice::describe());
        }
        // The user's stored language applies from the sign-in on.
        $locale = \App\Config\UserSettings::all($userId)['app_locale'] ?? null;
        if ($locale !== null) {
            $_SESSION['app_locale'] = $locale;
            \App\Support\Lang::useLocale($locale);
        }
    }
}
