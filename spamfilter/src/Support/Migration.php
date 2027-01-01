<?php

declare(strict_types=1);

namespace App\Support;

use App\Config\Database;

/**
 * Automatic check of schema and tables.
 */
final class Migration
{
    /** Increase when the SQLite additions in runSqlite() change. */
    private const SQLITE_REVISION = '2';

    public static function runAll(): void
    {
        try {
            $pdo = Database::pdo();
            $driver = $pdo->getAttribute(\PDO::ATTR_DRIVER_NAME);
            $isSqlite = ($driver === 'sqlite');

            // 1) Check / create tables
            if ($isSqlite) {
                self::runSqlite($pdo);
            } else {
                // 1) Check / create tables (MySQL)
                $pdo->exec("CREATE TABLE IF NOT EXISTS `spam_log` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `mailbox_id` INT NOT NULL,
                    `uid` INT NOT NULL,
                    `subject` VARCHAR(255) DEFAULT '',
                    `from_addr` VARCHAR(255) DEFAULT '',
                    `score` FLOAT DEFAULT 0,
                    `points` INT DEFAULT 0,
                    `action` VARCHAR(50) DEFAULT 'kept',
                    `reason` TEXT,
                    `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

                $pdo->exec("CREATE TABLE IF NOT EXISTS `training_log` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `mailbox_id` INT NOT NULL,
                    `label` VARCHAR(20) NOT NULL,
                    `features` LONGTEXT,
                    `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

                $pdo->exec("CREATE TABLE IF NOT EXISTS `rules` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `mailbox_id` INT DEFAULT 0,
                    `type` VARCHAR(20) NOT NULL,
                    `pattern` VARCHAR(255) NOT NULL,
                    `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

                $pdo->exec("CREATE TABLE IF NOT EXISTS `mailboxes` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `name` VARCHAR(100) NOT NULL,
                    `imap_host` VARCHAR(255) NOT NULL,
                    `imap_port` INT DEFAULT 993,
                    `imap_encryption` VARCHAR(20) DEFAULT 'ssl',
                    `imap_username` VARCHAR(255) NOT NULL,
                    `imap_password_enc` TEXT NOT NULL,
                    `inbox_folder` VARCHAR(100) DEFAULT 'INBOX',
                    `spam_folder` VARCHAR(100) DEFAULT 'INBOX.Spam',
                    `quarantine_folder` VARCHAR(100) DEFAULT 'INBOX.Quarantine',
                    `spam_mode` VARCHAR(20) DEFAULT 'spam',
                    `quarantine_days` INT DEFAULT 7,
                    `spam_retention_days` INT DEFAULT 30,
                    `threshold` FLOAT DEFAULT 0.8,
                    `enabled` TINYINT DEFAULT 1,
                    `last_uid` INT DEFAULT 0,
                    `last_run_at` DATETIME DEFAULT NULL,
                    `last_run_status` VARCHAR(20) DEFAULT NULL,
                    `last_error` TEXT,
                    `last_moved_count` INT DEFAULT 0,
                    `report_enabled` TINYINT DEFAULT 0,
                    `report_hour` INT DEFAULT 7,
                    `last_report_at` DATETIME DEFAULT NULL,
                    `trained_spam` INT DEFAULT 0,
                    `trained_ham` INT DEFAULT 0,
                    `auto_learn_spam` TINYINT DEFAULT 0,
                    `bayes_backend` VARCHAR(20) DEFAULT 'byjg',
                    `learning_until` DATETIME DEFAULT NULL,
                    `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

                $pdo->exec("CREATE TABLE IF NOT EXISTS `webauthn_credentials` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `credential_id` VARCHAR(255) NOT NULL,
                    `public_key` TEXT NOT NULL,
                    `counter` INT UNSIGNED DEFAULT 0,
                    `label` VARCHAR(255) DEFAULT '',
                    `user_handle` VARCHAR(255) DEFAULT '',
                    `record_json` LONGTEXT NULL,
                    `last_used_at` DATETIME DEFAULT NULL,
                    `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

                $pdo->exec("CREATE TABLE IF NOT EXISTS `settings` (
                    `key` VARCHAR(191) PRIMARY KEY,
                    `value` TEXT
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

                // Users: the same definition as in database/schema.sql
                // Only create what is missing: that way everything keeps running without the schema file too.
                $existing = array_map(static fn (string $t): string => substr($t, strlen(Database::prefix())), Database::tables(''));
                foreach (array_diff(['users', 'user_tokens', 'user_settings'], $existing) as $table) {
                    $pdo->exec(self::createStatement($table));
                }
                foreach (['totp_recovery_codes', 'trusted_devices', 'webauthn_credentials'] as $table) {
                    self::ensureColumn($pdo, $table, 'user_id', 'INT UNSIGNED NOT NULL DEFAULT 0');
                }

                // 2) Check for missing columns and add them if needed
                self::ensureColumn($pdo, 'rules', 'action', "VARCHAR(20) DEFAULT 'move'");
                self::ensureColumn($pdo, 'spam_log', 'source_type', "VARCHAR(50) DEFAULT 'local'");
                self::ensureColumn($pdo, 'spam_log', 'api_result', "VARCHAR(50) DEFAULT 'none'");
                self::ensureColumn($pdo, 'mailboxes', 'sa_enabled', "TINYINT DEFAULT NULL");
                self::ensureColumn($pdo, 'webauthn_credentials', 'user_handle', "VARCHAR(255) DEFAULT ''");
                self::ensureColumn($pdo, 'webauthn_credentials', 'record_json', "LONGTEXT NULL");
                self::ensureColumn($pdo, 'webauthn_credentials', 'last_used_at', "DATETIME DEFAULT NULL");

                self::ensureColumn($pdo, 'spam_log', 'mail_key', "CHAR(40) NULL, ADD INDEX `idx_spam_log_key` (`mailbox_id`, `mail_key`)");
                self::ensureColumn($pdo, 'release_tokens', 'log_id', "BIGINT UNSIGNED NULL");
                self::ensureColumn($pdo, 'mailboxes', 'uid_validity', "BIGINT UNSIGNED NULL");
                self::ensureColumn($pdo, 'mailboxes', 'login_failed_at', "DATETIME NULL");
                self::ensureColumn($pdo, 'mailboxes', 'login_error', "VARCHAR(500) NULL");
                self::ensureColumn($pdo, 'mailboxes', 'send_failed_at', "DATETIME NULL");
                self::ensureColumn($pdo, 'mailboxes', 'send_error', "VARCHAR(500) NULL");
                // Older installations have an ENUM that rejects the newer actions.
                $column = $pdo->query("SHOW COLUMNS FROM `spam_log` LIKE 'action'")->fetch(\PDO::FETCH_ASSOC);
                if (is_array($column) && str_starts_with(strtolower((string) ($column['Type'] ?? '')), 'enum')) {
                    $pdo->exec("ALTER TABLE `spam_log` MODIFY `action` VARCHAR(20) NOT NULL DEFAULT 'kept'");
                }

                self::mysqlOwnership($pdo);
                self::ensureColumn($pdo, 'users', 'email_verified_at', 'DATETIME NULL');
                self::ensureColumn($pdo, 'user_tokens', 'purpose', "VARCHAR(20) NOT NULL DEFAULT 'invite'");
                self::ensureColumn($pdo, 'user_tokens', 'reset_factor', 'TINYINT(1) NOT NULL DEFAULT 0');
                self::ensureColumn($pdo, 'user_tokens', 'sent_to', 'VARCHAR(190) NULL');

                // Observation mode: older ENUMs do not know the value yet.
                $column = $pdo->query("SHOW COLUMNS FROM `mailboxes` LIKE 'spam_mode'")->fetch(\PDO::FETCH_ASSOC);
                $type = is_array($column) ? strtolower((string) ($column['Type'] ?? '')) : '';
                if (str_starts_with($type, 'enum') && !str_contains($type, "'observe'")) {
                    $pdo->exec("ALTER TABLE `mailboxes` MODIFY `spam_mode` ENUM('spam','quarantine','mark','observe') NOT NULL DEFAULT 'spam'");
                }

                $pdo->exec("CREATE TABLE IF NOT EXISTS `learned_mails` (
                    `mailbox_id` INT UNSIGNED NOT NULL,
                    `mail_key` CHAR(40) NOT NULL,
                    `label` ENUM('spam','ham') NOT NULL,
                    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (`mailbox_id`,`mail_key`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

                // Update existing records
                $pdo->exec("UPDATE `spam_log` SET `source_type` = 'local' WHERE `source_type` IS NULL");
                $pdo->exec("UPDATE `spam_log` SET `api_result` = 'none' WHERE `api_result` IS NULL");
            }

            // The previous single admin becomes the first user.
            \App\Security\Users::adoptAdmin();
            \App\Security\Users::adoptMailboxes();
        } catch (\Throwable $e) {
            Logger::error('log.migration_failed', ['error' => $e->getMessage()]);
        }
    }

    /**
     * SQLite: create and complete the schema from database/schema.sql. Runs only when
     * the schema has changed, so that not every page view writes.
     */
    private static function runSqlite(\PDO $pdo): void
    {
        $schema = @file_get_contents(dirname(__DIR__, 2) . '/database/schema.sql');
        if ($schema === false) {
            return;
        }
        $version = crc32($schema . self::SQLITE_REVISION) & 0x7fffffff;
        if ((int) $pdo->query('PRAGMA user_version')->fetchColumn() === $version) {
            return;
        }

        // To rebuild a table the foreign keys have to be off: otherwise DROP TABLE
        // deletes all dependent log and learning data with it. The setting only takes
        // effect outside a transaction.
        $pdo->exec('PRAGMA foreign_keys = OFF');
        $pdo->exec('BEGIN IMMEDIATE');
        try {
            foreach (SqliteSchema::statements($schema) as $statement) {
                $pdo->exec($statement);
            }
            $pdo->exec("CREATE TABLE IF NOT EXISTS `webauthn_credentials` (
                `id` INTEGER PRIMARY KEY AUTOINCREMENT,
                `credential_id` TEXT NOT NULL,
                `public_key` TEXT NOT NULL,
                `counter` INTEGER DEFAULT 0,
                `label` TEXT DEFAULT '',
                `user_handle` TEXT DEFAULT '',
                `record_json` TEXT NULL,
                `last_used_at` TEXT DEFAULT NULL,
                `created_at` TEXT DEFAULT (NOW())
            )");
            self::ensureColumn($pdo, 'rules', 'action', "VARCHAR(20) DEFAULT 'move'");
            self::ensureColumn($pdo, 'spam_log', 'source_type', "VARCHAR(50) DEFAULT 'local'");
            self::ensureColumn($pdo, 'spam_log', 'api_result', "VARCHAR(50) DEFAULT 'none'");
            self::ensureColumn($pdo, 'mailboxes', 'sa_enabled', 'TINYINT DEFAULT NULL');
            foreach (['totp_recovery_codes', 'trusted_devices', 'webauthn_credentials'] as $table) {
                self::ensureColumn($pdo, $table, 'user_id', 'INTEGER NOT NULL DEFAULT 0');
            }
            self::ensureColumn($pdo, 'mailboxes', 'user_id', 'INTEGER NOT NULL DEFAULT 0');
            self::ensureColumn($pdo, 'mailboxes', 'login_failed_at', "TEXT NULL");
            self::ensureColumn($pdo, 'mailboxes', 'login_error', "TEXT NULL");
            self::ensureColumn($pdo, 'mailboxes', 'send_failed_at', "TEXT NULL");
            self::ensureColumn($pdo, 'mailboxes', 'send_error', "TEXT NULL");
            self::ensureColumn($pdo, 'rules', 'user_id', 'INTEGER NULL');
            self::ensureColumn($pdo, 'users', 'email_verified_at', 'TEXT NULL');
            self::ensureColumn($pdo, 'user_tokens', 'purpose', "TEXT NOT NULL DEFAULT 'invite'");
            self::ensureColumn($pdo, 'user_tokens', 'reset_factor', 'INTEGER NOT NULL DEFAULT 0');
            self::ensureColumn($pdo, 'user_tokens', 'sent_to', 'TEXT NULL');
            if (self::sqliteNamePerUser($pdo)) {
                // Triggers and indexes of the old table disappeared with it.
                foreach (SqliteSchema::statements($schema) as $statement) {
                    $pdo->exec($statement);
                }
            }
            $pdo->exec('PRAGMA user_version = ' . $version);
            $pdo->exec('COMMIT');
        } catch (\Throwable $e) {
            $pdo->exec('ROLLBACK');
            throw $e;
        } finally {
            $pdo->exec('PRAGMA foreign_keys = ON');
        }
    }

    /**
     * Mailbox names are unique per user. SQLite cannot change the constraint, so the
     * table is rebuilt with all columns.
     */
    private static function sqliteNamePerUser(\PDO $pdo): bool
    {
        $sql = (string) $pdo->query("SELECT `sql` FROM sqlite_master WHERE `type` = 'table' AND `name` = 'mailboxes'")->fetchColumn();
        if (!str_contains($sql, 'UNIQUE (`name`)')) {
            return false;
        }
        if ((int) $pdo->query('PRAGMA foreign_keys')->fetchColumn() !== 0) {
            throw new \RuntimeException('SQLite: foreign_keys');
        }
        $sql = str_replace('UNIQUE (`name`)', 'UNIQUE (`user_id`,`name`)', $sql);
        $sql = (string) preg_replace('/^CREATE TABLE\s+\S+/', 'CREATE TABLE `mailboxes_new`', $sql);
        $pdo->exec($sql);
        $pdo->exec('INSERT INTO `mailboxes_new` SELECT * FROM `mailboxes`');
        $pdo->exec('DROP TABLE `mailboxes`');
        $pdo->exec('ALTER TABLE `mailboxes_new` RENAME TO `mailboxes`');

        return true;
    }

    /** MariaDB/MySQL: owner columns, uniqueness per user, rule scope 'user'. */
    private static function mysqlOwnership(\PDO $pdo): void
    {
        self::ensureColumn($pdo, 'mailboxes', 'user_id', 'INT UNSIGNED NOT NULL DEFAULT 0');
        self::ensureColumn($pdo, 'rules', 'user_id', 'INT UNSIGNED NULL');

        $index = static fn (string $name): bool => $pdo->query("SHOW INDEX FROM `mailboxes` WHERE `Key_name` = '$name'")->fetchAll() !== [];
        if (!$index('uq_mailboxes_user_name')) {
            $pdo->exec('ALTER TABLE `mailboxes` ' . ($index('uq_mailboxes_name') ? 'DROP INDEX `uq_mailboxes_name`, ' : '')
                . 'ADD UNIQUE KEY `uq_mailboxes_user_name` (`user_id`,`name`)');
        }

        $column = $pdo->query("SHOW COLUMNS FROM `rules` LIKE 'scope'")->fetchAll(\PDO::FETCH_ASSOC)[0] ?? [];
        $type = strtolower((string) ($column['Type'] ?? ''));
        if (str_starts_with($type, 'enum') && !str_contains($type, "'user'")) {
            $pdo->exec("ALTER TABLE `rules` MODIFY `scope` ENUM('global','user','mailbox') NOT NULL DEFAULT 'global'");
        }
    }

    private static function createStatement(string $table): string
    {
        $schema = (string) @file_get_contents(dirname(__DIR__, 2) . '/database/schema.sql');
        preg_match('/CREATE TABLE IF NOT EXISTS `' . $table . '` \(.*?;\r?\n/s', $schema, $match);

        return $match[0] ?? throw new \RuntimeException('schema.sql: ' . $table);
    }

    private static function ensureColumn(\PDO $pdo, string $table, string $column, string $definition): void
    {
        try {
            // Work around the prepared statement problem with identifiers
            $stmt = $pdo->query($pdo->getAttribute(\PDO::ATTR_DRIVER_NAME) === 'sqlite'
                ? "SELECT 1 FROM pragma_table_info('$table') WHERE `name` = '$column'"
                : "SHOW COLUMNS FROM `$table` LIKE '$column'");
            $missing = $stmt->fetch() === false;
            $stmt->closeCursor();
            if ($missing) {
                Logger::info('log.migration_add_column', ['table' => $table, 'column' => $column]);
                $pdo->exec("ALTER TABLE `$table` ADD COLUMN `$column` $definition");
            }
        } catch (\Throwable $e) {
            Logger::error('log.migration_column_failed', ['table' => $table, 'column' => $column, 'error' => $e->getMessage()]);
            throw $e;
        }
    }
}
