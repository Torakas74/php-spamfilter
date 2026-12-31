<?php

declare(strict_types=1);

namespace App\Config;

use RuntimeException;
use App\Support\Logger;

/**
 * Central configuration.
 *
 * Order of sources (later ones win):
 *   1. defaults
 *   2. config/local.php (array) – practical on shared hosting
 *   3. environment variables (getenv)
 *
 * There are deliberately no secrets in the code.
 */
final class Config
{
    /** @var array<string,mixed>|null */
    private static ?array $data = null;

    /** @return array<string,mixed> */
    public static function load(): array
    {
        if (self::$data !== null) {
            return self::$data;
        }

        $defaults = [
            'APP_ENV'           => 'production',
            'APP_DEBUG'         => false,
            'APP_BASE_URL'      => '',
            'APP_TIMEZONE'      => 'Europe/Berlin',
            'APP_ENCRYPTION_KEY'=> '',
            'DB_DSN'            => '',
            'DB_DRIVER'         => 'mysql',   // mysql (also MariaDB) or sqlite
            'DB_PATH'           => '',        // SQLite file, empty = storage/db/spamfilter.sqlite
            'DB_JOURNAL'        => 'wal',     // SQLite: wal, on network drives delete
            'DB_HOST'           => 'localhost',
            'DB_PORT'           => 3306,
            'DB_NAME'           => '',
            'DB_USER'           => '',
            'DB_PASS'           => '',
            'DB_CHARSET'        => 'utf8mb4',
            'DB_PREFIX'         => '',        // Table prefix, MariaDB/MySQL only
            'ALLOW_PRIVATE_MAIL_HOSTS' => false, // Allow mail servers in one's own network
            'IMAP_TIMEOUT'      => 15,
            'MAILBOX_TIMEOUT'   => 30,
            'MAIL_MAX_BYTES'    => 100000,
            'MAX_MAILS_PER_RUN' => 500,
        ];

        $local = [];
        $localFile = self::appPath() . '/config/local.php';
        if (is_file($localFile)) {
            /** @psalm-suppress UnresolvableInclude */
            $loaded = require $localFile;
            if (is_array($loaded)) {
                $local = $loaded;
            }
        }

        $env = [];
        foreach (array_keys($defaults) as $key) {
            $value = getenv($key);
            if ($value !== false && $value !== '') {
                $env[$key] = $value;
            }
        }
        $debug = getenv('APP_DEBUG');
        if ($debug !== false && $debug !== '') {
            $env['APP_DEBUG'] = filter_var($debug, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE) ?? false;
        }
        $port = getenv('DB_PORT');
        if ($port !== false && $port !== '') {
            $env['DB_PORT'] = (int) $port;
        }

        /** @var array<string,mixed> $merged */
        $merged = array_merge($defaults, $local, $env);
        self::$data = $merged;

        return self::$data;
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        $data = self::load();

        return array_key_exists($key, $data) ? $data[$key] : $default;
    }

    public static function bool(string $key, bool $default = false): bool
    {
        $value = self::get($key, $default);
        if (is_bool($value)) {
            return $value;
        }

        return filter_var($value, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE) ?? $default;
    }

    public static function int(string $key, int $default = 0): int
    {
        $value = self::get($key, $default);

        return is_numeric($value) ? (int) $value : $default;
    }

    /** Root directory of the project (contains public/, src/, storage/ …). */
    public static function appPath(): string
    {
        return dirname(__DIR__, 2);
    }

    public static function path(string $relative = ''): string
    {
        $base = self::appPath();

        return $relative === '' ? $base : $base . '/' . ltrim($relative, '/');
    }

    public static function storage(string $relative = ''): string
    {
        $base = self::appPath() . '/storage';

        return $relative === '' ? $base : $base . '/' . ltrim($relative, '/');
    }

    /** Base URL of the application (for links in mails, e.g. release links). */
    public static function baseUrl(): string
    {
        $configured = trim((string) self::get('APP_BASE_URL', ''));
        if ($configured !== '') {
            return rtrim($configured, '/');
        }

        $https  = (($_SERVER['HTTPS'] ?? '') !== '' && ($_SERVER['HTTPS'] ?? '') !== 'off');
        $scheme = $https ? 'https' : 'http';
        $host   = (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
        $script = (string) ($_SERVER['SCRIPT_NAME'] ?? '/');
        $dir    = rtrim(str_replace('\\', '/', dirname($script)), '/');

        return $scheme . '://' . $host . $dir;
    }

    /**
     * Encryption key (32 bytes) from the environment.
     *
     * @throws RuntimeException if the key is missing or has the wrong length
     */
    public static function encryptionKey(): string
    {
        $raw = trim((string) self::get('APP_ENCRYPTION_KEY', ''));
        if ($raw === '') {
            throw new RuntimeException(
                \App\Support\Lang::t('x.app_encryption_key_is_missing_please_set_it', 'APP_ENCRYPTION_KEY is missing. Please set it (see .env.example or config/local.php).')
            );
        }

        $key = null;
        if (strlen($raw) === 64 && ctype_xdigit($raw)) {
            $key = hex2bin($raw);
        } elseif (strlen($raw) === 44) {
            $key = base64_decode($raw, true);
        } elseif (strlen($raw) === 32) {
            $key = $raw;
        }

        if ($key === false || $key === null || strlen($key) !== 32) {
            throw new RuntimeException(
                \App\Support\Lang::t('x.app_encryption_key_must_be_32_bytes_hex_base', 'APP_ENCRYPTION_KEY must be 32 bytes (hex, base64 or plain text). ')
                . 'Erzeugen: php -r "echo base64_encode(random_bytes(32));"'
            );
        }

        return $key;
    }

    /** @return array{dsn:string,user:string,pass:string} */
    public static function database(): array
    {
        // A ready-made DSN (e.g. for local tests with SQLite) takes precedence.
        $dsn = trim((string) self::get('DB_DSN', ''));
        if ($dsn !== '') {
            return [
                'dsn'  => $dsn,
                'user' => (string) self::get('DB_USER', ''),
                'pass' => (string) self::get('DB_PASS', ''),
            ];
        }

        if (self::isSqlite()) {
            return ['dsn' => 'sqlite:' . self::sqlitePath(), 'user' => '', 'pass' => ''];
        }

        $host = (string) self::get('DB_HOST', 'localhost');
        $port = self::int('DB_PORT', 3306);
        $name = (string) self::get('DB_NAME', '');
        $charset = (string) self::get('DB_CHARSET', 'utf8mb4');

        if ($name === '') {
            throw new RuntimeException(\App\Support\Lang::t('x.db_name_is_missing_see_env_example_or_config', 'DB_NAME is missing (see .env.example or config/local.php).'));
        }

        return [
            'dsn'  => sprintf('mysql:host=%s;port=%d;dbname=%s;charset=%s', $host, $port, $name, $charset),
            'user' => (string) self::get('DB_USER', ''),
            'pass' => (string) self::get('DB_PASS', ''),
        ];
    }

    public static function isSqlite(): bool
    {
        $dsn = trim((string) self::get('DB_DSN', ''));
        if ($dsn !== '') {
            return str_starts_with($dsn, 'sqlite:');
        }

        return strtolower(trim((string) self::get('DB_DRIVER', 'mysql'))) === 'sqlite';
    }

    /** Path of the SQLite file; relative values are based on the project directory. */
    public static function sqlitePath(): string
    {
        $path = trim((string) self::get('DB_PATH', ''));
        if ($path === '') {
            return self::storage('db/spamfilter.sqlite');
        }

        return str_starts_with($path, '/') ? $path : self::path($path);
    }

    public static function timezone(): string
    {
        $tz = (string) self::get('APP_TIMEZONE', 'Europe/Berlin');
        if (!in_array($tz, timezone_identifiers_list(), true)) {
            $tz = 'UTC';
        }

        return $tz;
    }
}
