<?php

declare(strict_types=1);

namespace App\Config;

use PDO;
use PDOException;
use Throwable;

/**
 * Database access. Prepared statements only, no string concatenation.
 */
final class Database
{
    private static ?PDO $pdo = null;
    private static bool $connecting = false;

    /** Indicates whether a database connection is currently being established. */
    public static function isConnecting(): bool
    {
        return self::$connecting;
    }

    public static function pdo(): PDO
    {
        if (self::$pdo instanceof PDO) {
            return self::$pdo;
        }

        self::$connecting = true;

        try {
            $cfg = Config::database();

            $sqlite = str_starts_with($cfg['dsn'], 'sqlite:');
            if ($sqlite) {
                self::prepareSqliteDirectory(substr($cfg['dsn'], 7));
            }
            $options = [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
                PDO::ATTR_STRINGIFY_FETCHES  => false,
            ];
            // PDO::connect() (PHP 8.4 and later) returns the driver class with createFunction().
            $prefix = str_starts_with($cfg['dsn'], 'mysql:') ? self::configuredPrefix() : '';
            if ($prefix !== '') {
                self::$pdo = new PrefixedPdo($cfg['dsn'], $cfg['user'], $cfg['pass'], $options, $prefix);
            } else {
                self::$pdo = method_exists(PDO::class, 'connect')
                    ? PDO::connect($cfg['dsn'], $cfg['user'], $cfg['pass'], $options)
                    : new PDO($cfg['dsn'], $cfg['user'], $cfg['pass'], $options);
            }

            // Database and PHP have to calculate in the same time zone: NOW() is compared
            // with points in time from date() (emergency link, trusted devices, statistics).
            if (self::$pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql') {
                self::$pdo->exec('SET time_zone = ' . self::$pdo->quote(date('P')));
            } elseif ($sqlite) {
                self::setUpSqlite(self::$pdo);
            }
        } catch (PDOException $e) {
            \App\Support\Logger::error('log.db_connect_failed', ['error' => $e->getMessage()]);
            throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.database_connection_failed', 'Database connection failed: %s'), $e->getMessage()), 0, $e);
        } finally {
            self::$connecting = false;
        }

        return self::$pdo;
    }

    /** Table prefix of this installation; with SQLite each one has its own file. */
    public static function prefix(): string
    {
        return self::isSqlite() ? '' : self::configuredPrefix();
    }

    private static function configuredPrefix(): string
    {
        $prefix = trim((string) Config::get('DB_PREFIX', ''));
        if (preg_match('/^[A-Za-z0-9_]{0,20}$/D', $prefix) !== 1) {
            throw new \RuntimeException('DB_PREFIX: A-Z, 0-9, _ (max. 20)');
        }

        return $prefix;
    }

    public static function isSqlite(): bool
    {
        return self::pdo()->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite';
    }

    /** Creates the directory of the database file and blocks web access to it. */
    private static function prepareSqliteDirectory(string $file): void
    {
        if ($file === '' || $file === ':memory:') {
            return;
        }
        $dir = dirname($file);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        if (!is_file($dir . '/.htaccess')) {
            @file_put_contents($dir . '/.htaccess', "Require all denied\n");
        }
        if (!is_file($file)) {
            @touch($file);
            @chmod($file, 0600);
        }
    }

    private static function setUpSqlite(PDO $pdo): void
    {
        // If another call (cron, web interface) is writing, wait.
        $pdo->exec('PRAGMA busy_timeout = 15000');
        $pdo->exec('PRAGMA foreign_keys = ON');
        $journal = strtolower((string) Config::get('DB_JOURNAL', 'wal')) === 'delete' ? 'DELETE' : 'WAL';
        $pdo->query('PRAGMA journal_mode = ' . $journal)->closeCursor();
        $pdo->exec('PRAGMA synchronous = ' . ($journal === 'WAL' ? 'NORMAL' : 'FULL'));

        // MySQL functions that occur in the queries. NOW() returns the time of the
        // application, like date(); SQLite itself only knows UTC and server time.
        $functions = [
            'NOW'      => [static fn (): string => date('Y-m-d H:i:s'), 0],
            'GREATEST' => [static fn (mixed ...$values): mixed => max($values), -1],
        ];
        foreach ($functions as $name => [$callback, $arguments]) {
            if (class_exists('Pdo\\Sqlite', false) && $pdo instanceof \Pdo\Sqlite) {
                $pdo->createFunction($name, $callback, $arguments);
            } else {
                $pdo->sqliteCreateFunction($name, $callback, $arguments);
            }
        }
    }

    /**
     * Start of the update part of an "insert or update".
     *
     * @param list<string> $key columns of the unique key
     */
    public static function onConflict(array $key): string
    {
        return self::isSqlite()
            ? ' ON CONFLICT (`' . implode('`, `', $key) . '`) DO UPDATE SET '
            : ' ON DUPLICATE KEY UPDATE ';
    }

    /** @return list<string> tables of this installation whose name (after the prefix) starts with $prefix; with full name */
    public static function tables(string $prefix): array
    {
        $like = addcslashes(self::prefix() . $prefix, '_%\\') . '%';
        $rows = self::isSqlite()
            ? self::fetchAll("SELECT `name` FROM `sqlite_master` WHERE `type` = 'table' AND `name` LIKE ? ESCAPE '\\'", [$like])
            : self::fetchAll('SHOW TABLES LIKE ' . self::pdo()->quote($like));

        return array_values(array_map(static fn (array $row): string => (string) reset($row), $rows));
    }

    public static function isConnected(): bool
    {
        try {
            self::pdo()->query('SELECT 1');

            return true;
        } catch (Throwable) {
            return false;
        }
    }

    /** @return array<int,array<string,mixed>> */
    public static function fetchAll(string $sql, array $params = []): array
    {
        $stmt = self::pdo()->prepare($sql);
        $stmt->execute($params);

        /** @var array<int,array<string,mixed>> $rows */
        $rows = $stmt->fetchAll();

        return $rows;
    }

    /** @return array<string,mixed>|null */
    public static function fetchOne(string $sql, array $params = []): ?array
    {
        $stmt = self::pdo()->prepare($sql);
        $stmt->execute($params);
        $row = $stmt->fetch();

        return $row === false ? null : $row;
    }

    public static function fetchValue(string $sql, array $params = []): mixed
    {
        $stmt = self::pdo()->prepare($sql);
        $stmt->execute($params);
        $value = $stmt->fetchColumn();

        return $value === false ? null : $value;
    }

    /** @return int number of affected rows */
    public static function execute(string $sql, array $params = []): int
    {
        try {
            $stmt = self::pdo()->prepare($sql);
            $stmt->execute($params);
            return $stmt->rowCount();
        } catch (\Throwable $e) {
            \App\Support\Logger::error('log.db_error', ['sql' => $sql, 'error' => $e->getMessage()]);
            throw $e;
        }
    }

    public static function insert(string $sql, array $params = []): int
    {
        self::execute($sql, $params);

        return (int) self::pdo()->lastInsertId();
    }

    /**
     * Runs a function inside a transaction.
     *
     * @template T
     * @param callable(PDO):T $callback
     * @return T
     */
    public static function transaction(callable $callback): mixed
    {
        $pdo = self::pdo();
        $own = !$pdo->inTransaction();

        if ($own) {
            $pdo->beginTransaction();
        }

        try {
            $result = $callback($pdo);
            if ($own) {
                $pdo->commit();
            }

            return $result;
        } catch (Throwable $e) {
            if ($own && $pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $e;
        }
    }
}
