<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Helper functions for the public pages.
 */
final class Page
{
    /** Enforces the sign-in and then the second factor. */
    public static function requireLogin(): void
    {
        \App\Security\Auth::startSession();
        if (!\App\Security\Auth::isAuthenticated()) {
            Request::flash('warn', Lang::t('login_required', 'Please sign in.'));
            Request::redirect('login.php');
        }
        if (\App\Security\Auth::mustSetupSecondFactor()
            && basename((string) ($_SERVER['SCRIPT_NAME'] ?? '')) !== 'security.php') {
            Request::flash('warn', Lang::t('u.setup_second_factor', 'Please set up a second factor first (authenticator app or passkey).'));
            Request::redirect('security.php');
        }
    }

    /** Pages only the admin may see. */
    public static function requireAdmin(): void
    {
        self::requireLogin();
        if (!\App\Security\Auth::isAdmin()) {
            Request::flash('warn', Lang::t('u.admin_only', 'This page is reserved for the administrator.'));
            Request::redirect('index.php');
        }
    }

    /** Pages with mail contents: the admin has no mailboxes of their own. */
    public static function requireMailboxUser(): void
    {
        self::requireLogin();
        if (\App\Security\Auth::isAdmin()) {
            Request::flash('warn', Lang::t('u.admin_no_mailboxes', 'The administrator has no mailboxes. Use a user account for your own mail.'));
            Request::redirect('users.php');
        }
    }

    /**
     * Stored reason ("Text (+6), Text (+1)") sorted by points. It is split only after
     * the points, because the texts contain commas.
     *
     * @return array<int,string>
     */
    public static function sortReasons(string $reason): array
    {
        $parts = array_values(array_filter(preg_split('/(?:(?<=\(\+\d\))|(?<=\(\+\d\d\))|(?<=\(\+\d{3}\))), /', $reason) ?: []));
        $points = static fn (string $part): int => preg_match('/\(\+(\d+)\)$/', $part, $m) === 1 ? (int) $m[1] : 0;
        usort($parts, static fn (string $a, string $b): int => $points($b) <=> $points($a));

        return $parts;
    }

    /** Outputs the finished page. */
    public static function render(string $title, string $content): void
    {
        echo Template::layout($title, $content);
    }

    /** Outputs a page without navigation (e.g. for the sign-in). */
    public static function renderNeutral(string $title, string $content): void
    {
        echo Template::layoutNeutral($title, $content);
    }

    /** Creates a status badge. */
    public static function badge(string $label, string $state = 'ok'): string
    {
        $allowed = ['ok', 'warn', 'error', 'muted'];
        $state = in_array($state, $allowed, true) ? $state : 'muted';

        return '<span class="badge ' . $state . '">' . Template::e($label) . '</span>';
    }

    /** Formats a timestamp. */
    public static function dateTime(mixed $value, string $fallback = '–'): string
    {
        if ($value === null || $value === '' || $value === '0000-00-00 00:00:00') {
            return $fallback;
        }
        $timestamp = is_numeric($value) ? (int) $value : strtotime((string) $value);
        if ($timestamp === false) {
            return $fallback;
        }

        return date('d.m.Y H:i', $timestamp);
    }

    /** Relative time ("12 min ago"). */
    public static function ago(mixed $value): string
    {
        if ($value === null || $value === '') {
            return '–';
        }
        $timestamp = is_numeric($value) ? (int) $value : strtotime((string) $value);
        if ($timestamp === false) {
            return '–';
        }
        $diff = time() - $timestamp;
        if ($diff < 0) {
            return Lang::t('ago_now', 'just now');
        }
        if ($diff < 60) {
            return Lang::t('ago_now', 'just now');
        }
        if ($diff < 3600) {
            return sprintf(Lang::t('ago_min', '%d min ago'), intdiv($diff, 60));
        }
        if ($diff < 86400) {
            return sprintf(Lang::t('ago_hours', '%d h ago'), intdiv($diff, 3600));
        }

        return sprintf(Lang::t('ago_days', '%d d ago'), intdiv($diff, 86400));
    }

    /**
     * Expected time span (seconds) after which a cron job counts as overdue. The
     * main run shall come every 15 minutes – after 30 minutes without a run it
     * counts as failed.
     */
    public static function expectedInterval(string $job): int
    {
        return match ($job) {
            'cron'         => 1800,
            'update-lists' => 26 * 3600,
            'update-rules' => 26 * 3600,
            'daily-report' => 26 * 3600,
            'maintenance'  => 8 * 86400,
            default        => 0,
        };
    }

    /** State of a cron job for the status display: ok, warn or muted. */
    public static function jobState(string $job, ?int $ageSeconds): string
    {
        if ($ageSeconds === null) {
            return 'muted';
        }
        $expected = self::expectedInterval($job);
        if ($expected > 0 && $ageSeconds > $expected) {
            return 'warn';
        }

        return 'ok';
    }
}
