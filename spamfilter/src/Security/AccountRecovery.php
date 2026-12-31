<?php

declare(strict_types=1);

namespace App\Security;

use App\Config\Config;
use App\Config\Settings;
use App\Config\UserSettings;
use App\Report\DailyReport;
use App\Support\Audit;
use App\Support\Lang;
use App\Support\Logger;
use App\Support\Mailer;

/**
 * Access links by email and notices about changes to the account.
 *
 * With self-service the email alone is never enough: whoever sets a new password
 * needs the second factor, whoever resets the second factor needs the password.
 * If both are lost, only the admin can help.
 */
final class AccountRecovery
{
    private const PER_ACCOUNT = 3;
    private const PER_IP = 5;

    /**
     * Address of the application from the configuration. Never from the Host header:
     * otherwise links in mails could be redirected to foreign servers.
     */
    public static function baseUrl(): ?string
    {
        $url = trim((string) Config::get('APP_BASE_URL', '')) ?: trim(Settings::getString('app.base_url', ''));

        return $url !== '' ? rtrim($url, '/') : null;
    }

    /**
     * Sends a one-time link.
     *
     * @param string $purpose invite (admin), password or factor (requested oneself)
     */
    public static function sendLink(int $userId, string $purpose, bool $resetFactor, string $address): bool
    {
        return UserSettings::runAs($userId, static fn () => self::sendLinkNow($userId, $purpose, $resetFactor, $address));
    }

    private static function sendLinkNow(int $userId, string $purpose, bool $resetFactor, string $address): bool
    {
        $base = self::baseUrl();
        if ($base === null || $address === '') {
            Logger::warning('log.account_mail_failed', ['user' => $userId, 'error' => 'app.base_url']);

            return false;
        }
        $user = Users::find($userId);
        $token = Users::createToken($userId, $purpose, $resetFactor, $address);
        $text = sprintf(Lang::t('u.mail_link_intro', 'A link for your spam filter account "%s" was requested:'), (string) ($user['username'] ?? '')) . "\n\n"
            . $base . '/invite.php?token=' . $token . "\n\n"
            . sprintf(Lang::t('u.mail_link_info', 'It can be used once and is valid for %d hours. If you did not expect this email, ignore it and tell your administrator. Once you have used the link, you can delete this email.'), Users::INVITE_HOURS);

        return self::send($userId, $address, Lang::t('u.mail_link_subject', 'Spam filter: your access link'), $text);
    }

    /**
     * Requested oneself from the sign-in page. No return value: the response must
     * not reveal whether the account exists.
     */
    public static function request(string $username, string $purpose, string $ip): void
    {
        if (!in_array($purpose, ['password', 'factor'], true) || RateLimiter::tooMany('recover', $ip, self::PER_IP, 60)) {
            return;
        }
        RateLimiter::record('recover', $ip, true);

        $user = Users::findByLogin($username);
        // The admin has their own emergency access.
        if ($user === null || $user['role'] === 'admin' || (int) $user['active'] !== 1 || $user['password_hash'] === '') {
            return;
        }
        $id = (int) $user['id'];
        $address = Users::verifiedEmail($id);
        // Without a code app there is no second proof for a new password:
        // with a passkey one signs in and sets it under "Security".
        $usable = $purpose === 'password' ? TwoFactor::isEnabled($id) : Auth::hasSecondFactor($id);
        if ($address === null || !$usable || RateLimiter::tooMany('recover_account', 'u:' . $id, self::PER_ACCOUNT, 60)) {
            return;
        }
        RateLimiter::record('recover_account', 'u:' . $id, true);
        Audit::log('user.recovery_requested', 'user', (string) $id, ['purpose' => $purpose]);
        self::sendLink($id, $purpose, false, $address);
    }

    /** Notice to the confirmed address, so that misuse gets noticed. */
    public static function notify(int $userId, string $event): void
    {
        UserSettings::runAs($userId, static fn () => self::notifyNow($userId, $event));
    }

    private static function notifyNow(int $userId, string $event): void
    {
        $address = Users::verifiedEmail($userId);
        if ($address === null) {
            return;
        }
        $what = match ($event) {
            'password' => Lang::t('u.notice_password', 'The password of your account was set anew.'),
            'factor'   => Lang::t('u.notice_factor', 'The second factor of your account was reset.'),
            default    => Lang::t('u.notice_link', 'The administrator created a new access link for your account.'),
        };
        self::send($userId, $address, Lang::t('u.notice_subject', 'Spam filter: change to your account'),
            $what . "\n\n" . sprintf(Lang::t('u.notice_info', 'Time: %s. If this was not you, tell your administrator.'), date('d.m.Y H:i')));
    }

    /**
     * Sign-in from an unknown device. The admin gets at most one such mail in
     * 24 hours.
     */
    public static function newDevice(int $userId, string $device, string $ip): void
    {
        $user = Users::find($userId);
        if ($user === null) {
            return;
        }
        $admin = $user['role'] === 'admin';
        $address = $admin
            ? (Settings::getString('admin.email_verified_at', '') !== '' ? Settings::getString('admin.email', '') : '')
            : (string) Users::verifiedEmail($userId);
        if ($address === '' || ($admin && RateLimiter::count('device_notice', 'u:' . $userId, 24 * 60) > 0)) {
            return;
        }
        RateLimiter::record('device_notice', 'u:' . $userId, true);
        UserSettings::runAs($admin ? 0 : $userId, static function () use ($userId, $user, $address, $device, $ip): void {
            $text = sprintf(Lang::t('u.device_new', 'Someone signed in to the account "%s" from a new device.'), (string) $user['username']) . "\n\n"
                . sprintf(Lang::t('u.device_details', 'Time: %1$s, device: %2$s, IP address: %3$s'), date('d.m.Y H:i'), $device, $ip) . "\n\n"
                . Lang::t('u.device_info', 'If this was you, there is nothing to do. Otherwise change your password and check your second factor on the Security page.');
            self::send($userId, $address, Lang::t('u.device_subject', 'Spam filter: sign-in from a new device'), $text);
        });
    }

    /**
     * Repeated failed attempts: to the user and to the admin. Cannot be switched off.
     */
    public static function attack(string $kind, int $userId, string $ip): void
    {
        $user = Users::find($userId);
        if ($user === null) {
            return;
        }
        $name = (string) $user['username'];
        // If the admin is affected, the message to them is enough.
        $address = $user['role'] === 'admin' ? null : Users::verifiedEmail($userId);
        if ($address !== null) {
            UserSettings::runAs($userId, static function () use ($kind, $userId, $name, $address, $ip): void {
                $text = sprintf($kind === 'factor'
                    ? Lang::t('u.attack_factor', 'Someone entered the correct password of the account "%s" but failed the second factor several times.')
                    : Lang::t('u.attack_password', 'There were several failed sign-in attempts for the account "%s".'), $name) . "\n\n"
                    . sprintf(Lang::t('u.attack_details', 'Time: %1$s, IP address: %2$s'), date('d.m.Y H:i'), $ip) . "\n\n"
                    . ($kind === 'factor'
                        ? Lang::t('u.attack_factor_info', 'If this was not you, change your password immediately on the Security page.')
                        : Lang::t('u.attack_password_info', 'If this was you, there is nothing to do. Your account stays protected by your second factor.'));
                self::send($userId, $address, Lang::t('u.attack_subject', 'Spam filter: failed sign-in attempts'), $text);
            });
        }
        self::notifyAdmin($kind === 'factor' ? 'factor' : 'lockout', $name, $ip);
    }

    /** Tells the admin that an account has been locked (to their confirmed address). */
    public static function notifyAdmin(string $event, string $username, string $ip = ''): void
    {
        UserSettings::runAs(0, static fn () => self::notifyAdminNow($event, $username, $ip));
    }

    private static function notifyAdminNow(string $event, string $username, string $ip = ''): void
    {
        $address = Settings::getString('admin.email', '');
        if ($address === '' || Settings::getString('admin.email_verified_at', '') === '') {
            return;
        }
        $text = match ($event) {
            'disabled' => sprintf(Lang::t('u.admin_disabled', 'The account "%s" was disabled. Its mailboxes are no longer processed.'), $username),
            'factor'   => sprintf(Lang::t('u.admin_factor', 'For the account "%1$s" the password was correct but the second factor failed several times. Last attempt from %2$s.'), $username, $ip),
            default    => sprintf(Lang::t('u.admin_attempts', 'Several failed sign-in attempts for the account "%1$s". Further attempts are slowed down for up to %2$d minutes. Last attempt from %3$s.'), $username, RateLimiter::WINDOW_MINUTES, $ip),
        };
        $subject = $event === 'disabled'
            ? Lang::t('u.admin_lock_subject', 'Spam filter: account locked')
            : Lang::t('u.attack_subject', 'Spam filter: failed sign-in attempts');

        self::send(0, $address, $subject, $text . "\n\n" . date('d.m.Y H:i'));
    }

    private static function send(int $userId, string $address, string $subject, string $text): bool
    {
        $html = (string) preg_replace('~https?://[^\s<]+~', '<a href="$0">$0</a>', nl2br(htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'), false));
        $ok = Mailer::send($address, $subject, '<p>' . $html . '</p>', $text, DailyReport::smtpConfig([]));
        if (!$ok) {
            Logger::warning('log.account_mail_failed', ['user' => $userId, 'error' => Mailer::lastError()]);
        }

        return $ok;
    }
}
