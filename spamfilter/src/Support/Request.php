<?php

declare(strict_types=1);

namespace App\Support;

use App\Config\Config;

/**
 * Access to the HTTP input. Everything is typed and without unchecked redirects.
 */
final class Request
{
    public static function method(): string
    {
        return strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    }

    public static function isPost(): bool
    {
        return self::method() === 'POST';
    }

    public static function post(string $key, mixed $default = null): mixed
    {
        $value = $_POST[$key] ?? $default;

        return is_string($value) ? trim($value) : $value;
    }

    public static function postInt(string $key, int $default = 0): int
    {
        $value = self::post($key, null);

        return is_numeric($value) ? (int) $value : $default;
    }

    public static function postFloat(string $key, float $default = 0.0): float
    {
        $value = self::post($key, null);

        return is_numeric($value) ? (float) $value : $default;
    }

    public static function postBool(string $key): bool
    {
        $value = self::post($key, null);

        return in_array($value, ['1', 1, 'true', 'on', 'yes'], true);
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        $value = $_GET[$key] ?? $default;

        return is_string($value) ? trim($value) : $value;
    }

    public static function getInt(string $key, int $default = 0): int
    {
        $value = self::get($key, null);

        return is_numeric($value) ? (int) $value : $default;
    }

    public static function getFloat(string $key, float $default = 0.0): float
    {
        $value = self::get($key, null);

        return is_numeric($value) ? (float) $value : $default;
    }

    public static function ip(): string
    {
        $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');

        return substr($ip, 0, 45);
    }

    public static function userAgent(): string
    {
        return substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 200);
    }

    /** Base URL of the application (without file names). */
    public static function baseUrl(): string
    {
        return Config::baseUrl();
    }

    /** URL within the application. */
    public static function url(string $path = ''): string
    {
        $base = rtrim(self::baseUrl(), '/');
        if ($path === '') {
            return $base . '/';
        }

        return $base . '/' . ltrim($path, '/');
    }

    public static function redirect(string $path): void
    {
        $target = str_starts_with($path, 'http') ? $path : self::url($path);
        header('Location: ' . $target, true, 302);
        exit;
    }

    public static function flash(string $type, string $message): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            return;
        }
        $_SESSION['_flashes'][] = ['type' => $type, 'message' => $message];
    }

    /** @return array<int,array{type:string,message:string}> */
    public static function flashes(): array
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            return [];
        }
        $flashes = $_SESSION['_flashes'] ?? [];
        unset($_SESSION['_flashes']);

        return is_array($flashes) ? $flashes : [];
    }

    /** Checks whether the request comes from another host (Host header). */
    public static function sameOrigin(): bool
    {
        $host = (string) ($_SERVER['HTTP_HOST'] ?? '');
        if ($host === '') {
            return true;
        }
        $base = parse_url(self::baseUrl(), PHP_URL_HOST);

        return $base === null || $host === $base || str_ends_with($host, '.' . $base);
    }
}
