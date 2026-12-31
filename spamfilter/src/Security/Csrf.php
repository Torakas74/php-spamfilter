<?php

declare(strict_types=1);

namespace App\Security;

use App\Support\Logger;

/**
 * CSRF token per session. Checked on EVERY POST request.
 */
final class Csrf
{
    private const KEY = '_csrf_token';

    public static function token(): string
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            return '';
        }
        $token = $_SESSION[self::KEY] ?? '';
        if (!is_string($token) || $token === '') {
            $token = bin2hex(random_bytes(32));
            $_SESSION[self::KEY] = $token;
        }

        return $token;
    }

    public static function check(?string $token): bool
    {
        if (session_status() !== PHP_SESSION_ACTIVE || $token === null || $token === '') {
            return false;
        }
        $expected = (string) ($_SESSION[self::KEY] ?? '');
        $ok = ($expected !== '' && hash_equals($expected, $token));

        if (!$ok) {
            Logger::warning('log.csrf');
        }

        return $ok;
    }

    /** Checks the token from the current POST data. */
    public static function checkRequest(): bool
    {
        $token = $_POST['_csrf'] ?? null;

        return is_string($token) && self::check($token);
    }

    public static function field(): string
    {
        return '<input type="hidden" name="_csrf" value="' . htmlspecialchars(self::token(), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '">';
    }
}
