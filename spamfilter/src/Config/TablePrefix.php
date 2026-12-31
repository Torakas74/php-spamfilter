<?php

declare(strict_types=1);

namespace App\Config;

/**
 * Puts a prefix in front of the tables (DB_PREFIX, MariaDB/MySQL only) so that
 * several installations can share one database. The queries in the program keep
 * naming the tables without a prefix; it is added centrally.
 */
final class TablePrefix
{
    /** All tables of the schema. A new table belongs in here too. */
    public const TABLES = [
        'audit_log', 'bayes_tokens', 'emergency_requests', 'learned_mails', 'login_attempts', 'mailboxes',
        'release_tokens', 'rules', 'settings', 'spam_log', 'totp_recovery_codes', 'training_log',
        'trusted_devices', 'user_settings', 'user_tokens', 'users', 'webauthn_credentials',
    ];

    /** Random prefix for a new installation, e.g. sf3a9c_. */
    public static function generate(): string
    {
        return 'sf' . bin2hex(random_bytes(2)) . '_';
    }

    /** Does a table with this prefix already exist in the database? (MariaDB/MySQL) */
    public static function isTaken(\PDO $pdo, string $prefix): bool
    {
        $existing = array_map('strtolower', $pdo->query('SHOW TABLES')->fetchAll(\PDO::FETCH_COLUMN));
        $wanted = array_map(static fn (string $table): string => strtolower($prefix . $table), self::TABLES);

        return array_intersect($wanted, $existing) !== [];
    }

    public static function apply(string $sql, string $prefix): string
    {
        if ($prefix === '') {
            return $sql;
        }
        // Table names always follow one of these words; columns of the same name stay
        // untouched that way.
        $sql = (string) preg_replace(
            '/\b(FROM|JOIN|INTO|UPDATE|TRUNCATE|REFERENCES|TABLE(?:\s+IF(?:\s+NOT)?\s+EXISTS)?)(\s+)(`?)(' . implode('|', self::TABLES) . ')\b/i',
            '$1$2$3' . $prefix . '$4',
            $sql
        );

        // Names of foreign keys are database-wide, not per table.
        return (string) preg_replace('/\b(CONSTRAINT\s+`)/i', '$1' . $prefix, $sql);
    }
}
