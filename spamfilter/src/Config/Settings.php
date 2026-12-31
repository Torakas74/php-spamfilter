<?php

declare(strict_types=1);

namespace App\Config;

/**
 * Key/value settings from the `settings` table.
 *
 * The admin password hash is deliberately never returned through get() –
 * getSecretHash() exists for that.
 */
final class Settings
{
    /** @var array<string,string>|null */
    private static ?array $cache = null;

    /** @var array<string,string> overrides of the user currently being worked for */
    private static array $overrides = [];

    /**
     * Runs $fn with the given overrides, see UserSettings::runAs().
     *
     * @param array<string,string> $overrides
     */
    public static function withOverrides(array $overrides, callable $fn): mixed
    {
        $previous = self::$overrides;
        self::$overrides = $overrides;
        try {
            return $fn();
        } finally {
            self::$overrides = $previous;
        }
    }

    /** @return array<string,string> */
    public static function all(): array
    {
        if (self::$cache !== null) {
            return self::$cache;
        }

        try {
            $rows = Database::fetchAll('SELECT `key`, `value` FROM `settings`');
        } catch (\Throwable) {
            return [];
        }
        $data = [];
        foreach ($rows as $row) {
            $data[(string) $row['key']] = (string) ($row['value'] ?? '');
        }

        self::$cache = $data;

        return $data;
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        if (array_key_exists($key, self::$overrides)) {
            return self::$overrides[$key];
        }
        $all = self::all();

        return array_key_exists($key, $all) ? $all[$key] : $default;
    }

    public static function set(string $key, mixed $value): void
    {
        $text = is_bool($value) ? ($value ? '1' : '0') : (string) $value;

        Database::execute(
            'INSERT INTO `settings` (`key`, `value`) VALUES (?, ?) '
            . Database::onConflict(['key']) . '`value` = ?',
            [$key, $text, $text]
        );
        self::$cache = null;
    }

    public static function delete(string $key): void
    {
        Database::execute('DELETE FROM `settings` WHERE `key` = ?', [$key]);
        self::$cache = null;
    }

    public static function getBool(string $key, bool $default = false): bool
    {
        $value = self::get($key, null);
        if ($value === null) {
            return $default;
        }

        return filter_var($value, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE) ?? $default;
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

    public static function getString(string $key, string $default = ''): string
    {
        $value = self::get($key, null);

        return $value === null ? $default : (string) $value;
    }

    /** @return array<int|string,mixed> */
    public static function getArray(string $key): array
    {
        $raw = self::getString($key, '');
        if ($raw === '') {
            return [];
        }
        $decoded = json_decode($raw, true);

        return is_array($decoded) ? $decoded : [];
    }

    public static function setArray(string $key, array $value): void
    {
        self::set($key, json_encode($value, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    }
}
