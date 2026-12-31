<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Daily logs in storage/logs/. Passwords, tokens or mail contents are never
 * logged – only the key names are secret.
 */
final class Logger
{
    private static string $dir = '';
    private static string $channel = 'app';

    /** @var array<string,mixed> fields put in front of every line (run, mailbox, UID). */
    private static array $context = [];

    public const CHANNELS = ['cron', 'app', 'report', 'lists', 'rules', 'maintenance', 'error'];

    private const SECRET_KEYS = [
        'password', 'passwd', 'pass', 'secret', 'token', 'key', 'authorization',
        'imap_password_enc', 'smtp_password_enc', 'totp_secret_enc', 'secret_enc',
        'hash', 'code', 'otp',
    ];

    private const LEVEL_PRIORITY = [
        'debug'   => 0,
        'info'    => 1,
        'warning' => 2,
        'error'   => 3,
        'none'    => 4,
    ];

    public static function shouldLog(string $level): bool
    {
        // Guard against recursion: Config::load() → Logger::debug() → Settings::all() → Database::fetchAll() → Config::database()
        if (\App\Config\Database::isConnecting()) {
            return false;
        }
        $configured = strtolower(class_exists(\App\Config\Settings::class) ? \App\Config\Settings::getString('log.level', 'info') : 'info');
        $minPriority = self::LEVEL_PRIORITY[$configured] ?? 1;
        $levelPriority = self::LEVEL_PRIORITY[strtolower($level)] ?? 1;

        return $levelPriority >= $minPriority;
    }

    public static function configure(string $dir, string $channel = 'app'): void
    {
        self::$dir = rtrim($dir, '/');
        self::$channel = $channel;

        if (!is_dir(self::$dir)) {
            @mkdir(self::$dir, 0700, true);
        }
    }

    public static function channel(string $channel): void
    {
        self::$channel = $channel;
    }

    public static function currentChannel(): string
    {
        return self::$channel;
    }

    /**
     * Adds the fields that appear in every line from now on.
     *
     * @param array<string,mixed> $add
     * @return array<string,mixed> the previous state for restore()
     */
    public static function context(array $add): array
    {
        $previous = self::$context;
        self::$context = array_merge(self::$context, $add);

        return $previous;
    }

    /** @param array<string,mixed> $context */
    public static function restore(array $context): void
    {
        self::$context = $context;
    }

    /** Identifier by which all lines of a run can be found together. */
    public static function newRunId(): string
    {
        return bin2hex(random_bytes(3));
    }

    /** Milliseconds since a point in time remembered with microtime(true). */
    public static function ms(float $since): int
    {
        return (int) round((microtime(true) - $since) * 1000);
    }

    public static function debug(string $message, array $context = []): void
    {
        self::write('debug', $message, $context);
    }

    public static function info(string $message, array $context = []): void
    {
        self::write('info', $message, $context);
    }

    public static function warning(string $message, array $context = []): void
    {
        self::write('warning', $message, $context);
    }

    public static function error(string $message, array $context = []): void
    {
        self::write('error', $message, $context);
    }

    public static function write(string $level, string $message, array $context = []): void
    {
        if (!self::shouldLog($level)) {
            return;
        }

        if (self::$dir === '') {
            self::configure(dirname(__DIR__, 2) . '/storage/logs');
        }

        // Messages with a "log." key appear in the configured language.
        if (str_starts_with($message, 'log.')) {
            $message = Lang::system($message);
        }

        $context = array_merge(self::$context, $context);

        $line = sprintf(
            "[%s] %-7s %s%s\n",
            date('Y-m-d H:i:s'),
            strtoupper($level),
            $message,
            $context === [] ? '' : ' ' . self::encodeContext($context)
        );

        $file = self::file(self::$channel);
        @file_put_contents($file, $line, FILE_APPEND | LOCK_EX);
        @chmod($file, 0640);

        if ($level === 'error') {
            @file_put_contents(
                self::file('error'),
                $line,
                FILE_APPEND | LOCK_EX
            );
        }
    }

    public static function file(string $channel): string
    {
        return self::$dir . '/' . $channel . '-' . date('Y-m-d') . '.log';
    }

    /**
     * Last lines of a log file. Debug logs grow large quickly, so at most the end of
     * the file is read.
     *
     * @param string $minLevel only this level and higher ('' = all)
     * @return array<int,string>
     */
    public static function tail(string $channel, int $lines = 100, string $date = '', string $minLevel = '', string $search = ''): array
    {
        $file = self::path($channel, $date);
        if ($file === null) {
            return [];
        }

        $size = (int) @filesize($file);
        $content = (string) @file_get_contents($file, false, null, max(0, $size - 2_000_000));
        $min = self::LEVEL_PRIORITY[$minLevel] ?? 0;

        $all = array_filter(explode("\n", $content), static function (string $line) use ($min, $search): bool {
            if (trim($line) === '' || ($search !== '' && stripos($line, $search) === false)) {
                return false;
            }
            $level = preg_match('/^\[[^\]]+\] (\w+)/', $line, $m) === 1 ? strtolower($m[1]) : '';

            return $min === 0 || (self::LEVEL_PRIORITY[$level] ?? 0) >= $min;
        });

        return array_slice(array_values($all), -$lines);
    }

    /** Path of an existing log file; only known channels and real dates. */
    public static function path(string $channel, string $date = ''): ?string
    {
        $date = $date !== '' ? $date : date('Y-m-d');
        if (!in_array($channel, self::CHANNELS, true) || preg_match('/^\d{4}-\d{2}-\d{2}$/D', $date) !== 1) {
            return null;
        }
        $file = self::$dir . '/' . $channel . '-' . $date . '.log';

        return is_file($file) ? $file : null;
    }

    /** @return array<int,string> days with logs, newest first */
    public static function dates(): array
    {
        $dates = [];
        foreach (glob(self::$dir . '/*.log') ?: [] as $file) {
            if (preg_match('/-(\d{4}-\d{2}-\d{2})\.log$/', $file, $m) === 1) {
                $dates[$m[1]] = true;
            }
        }
        krsort($dates);

        return array_keys($dates);
    }

    /** @param array<string,mixed> $context */
    private static function encodeContext(array $context): string
    {
        return (string) json_encode(
            self::clean($context, 0),
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR
        );
    }

    /**
     * Redacts secrets in nested values too and limits the length.
     *
     * @param array<array-key,mixed> $values
     * @return array<array-key,mixed>
     */
    private static function clean(array $values, int $depth): array
    {
        $safe = [];
        foreach (array_slice($values, 0, 100, true) as $key => $value) {
            $name = strtolower((string) $key);
            // Numbers and booleans are never a secret (e.g. "tokens": 12).
            if (is_string($value) || is_array($value) || in_array($name, ['code', 'otp'], true)) {
                foreach (self::SECRET_KEYS as $secret) {
                    if (str_contains($name, $secret)) {
                        $value = '[redacted]';
                        break;
                    }
                }
            }
            if (is_string($value)) {
                $safe[$key] = strlen($value) > 400 ? mb_strcut($value, 0, 400, 'UTF-8') . '…' : $value;
            } elseif (is_array($value)) {
                $safe[$key] = $depth < 3 ? self::clean($value, $depth + 1) : '[' . count($value) . ']';
            } elseif (is_scalar($value) || $value === null) {
                $safe[$key] = is_float($value) ? round($value, 4) : $value;
            } else {
                $safe[$key] = '[' . get_debug_type($value) . ']';
            }
        }

        return $safe;
    }
}
