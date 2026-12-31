<?php

declare(strict_types=1);

namespace App\Security;

use App\Report\DailyReport;
use App\Support\Lang;
use App\Support\Mailer;
use App\Support\Request;

/**
 * Confirms a user's email address. The application only sends reports and test
 * mails for the user to a confirmed address.
 */
final class EmailVerification
{
    private const KEY = '_user_email_code';
    private const PER_HOUR = 3;

    /** @return string|null error message, null if the code is on its way */
    public static function request(int $userId, string $address): ?string
    {
        if (filter_var($address, FILTER_VALIDATE_EMAIL) === false || strlen($address) > 190) {
            return Lang::t('u.invalid_email', 'The email address is invalid.');
        }
        // The address can be chosen freely: without a limit third parties could be flooded.
        $ip = Request::ip();
        if (RateLimiter::tooMany('email_code', 'u:' . $userId, self::PER_HOUR, 60)
            || RateLimiter::tooMany('email_code', $ip, self::PER_HOUR * 3, 60)) {
            return Lang::t('u.too_many_mails', 'Too many emails. Please try again in an hour.');
        }
        RateLimiter::record('email_code', 'u:' . $userId, true);
        RateLimiter::record('email_code', $ip, true);

        $code = (string) random_int(10000000, 99999999);
        $text = sprintf(Lang::t('x.confirmation_code', 'Confirmation code: %s (valid for 30 minutes)'), $code);
        if (!Mailer::send($address, Lang::t('u.verify_subject', 'Spam filter: confirm your email address'), '', $text, DailyReport::smtpConfig([]))) {
            return Lang::t('u.send_failed', 'The email could not be sent. Please tell your administrator.');
        }
        $_SESSION[self::KEY] = ['user' => $userId, 'address' => $address, 'hash' => hash('sha256', $code), 'expires' => time() + 1800, 'tries' => 0];

        return null;
    }

    /** Address for which a code is currently open. */
    public static function pending(int $userId): ?string
    {
        $pending = $_SESSION[self::KEY] ?? null;

        return is_array($pending) && $pending['user'] === $userId && $pending['expires'] >= time() && $pending['tries'] < 5
            ? (string) $pending['address'] : null;
    }

    public static function confirm(int $userId, string $code): bool
    {
        if (self::pending($userId) === null) {
            return false;
        }
        if (!hash_equals((string) $_SESSION[self::KEY]['hash'], hash('sha256', trim($code)))) {
            $_SESSION[self::KEY]['tries']++;

            return false;
        }
        Users::setVerifiedEmail($userId, (string) $_SESSION[self::KEY]['address']);
        unset($_SESSION[self::KEY]);

        return true;
    }
}
