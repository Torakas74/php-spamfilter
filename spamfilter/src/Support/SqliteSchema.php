<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Derives the SQLite version from database/schema.sql. So there is only one
 * schema to maintain. Exactly the notation of this file is understood.
 *
 * NOW() is a function registered in SQLite by App\Config\Database.
 */
final class SqliteSchema
{
    /** @return list<string> */
    public static function statements(string $sql): array
    {
        // Remove comments; "--" inside a string stays.
        $lines = [];
        foreach (preg_split('/\r?\n/', $sql) ?: [] as $line) {
            $pos = strpos($line, '--');
            if ($pos !== false && substr_count(substr($line, 0, $pos), "'") % 2 === 0) {
                $line = substr($line, 0, $pos);
            }
            $lines[] = rtrim($line);
        }

        $out = [];
        foreach (preg_split('/;[ \t]*(?=\n|$)/', implode("\n", $lines)) ?: [] as $statement) {
            $statement = trim($statement);
            if ($statement === '' || str_starts_with($statement, 'SET ')) {
                continue;
            }
            if (preg_match('/^CREATE TABLE IF NOT EXISTS `(\w+)` \((.*)\)[^)]*$/s', $statement, $m) === 1) {
                array_push($out, ...self::table($m[1], $m[2]));
                continue;
            }
            $out[] = preg_replace('/^INSERT IGNORE /', 'INSERT OR IGNORE ', $statement);
        }

        return $out;
    }

    /** @return list<string> */
    private static function table(string $table, string $body): array
    {
        $columns = [];
        $after = [];
        foreach (preg_split('/,[ \t]*\n/', trim($body)) ?: [] as $item) {
            $item = trim((string) preg_replace('/\s+/', ' ', $item));
            if (preg_match('/^KEY `(\w+)` (\(.+\))$/', $item, $m) === 1) {
                $after[] = "CREATE INDEX IF NOT EXISTS `{$m[1]}` ON `$table` {$m[2]}";
                continue;
            }
            if (preg_match('/^UNIQUE KEY `\w+` (\(.+\))$/', $item, $m) === 1) {
                $columns[] = "UNIQUE {$m[1]}";
                continue;
            }
            if (preg_match('/^`(\w+)` .*\bAUTO_INCREMENT\b/', $item, $m) === 1) {
                $columns[] = "`{$m[1]}` INTEGER PRIMARY KEY AUTOINCREMENT";
                continue;
            }
            if ($item === 'PRIMARY KEY (`id`)') {
                continue; // is already on the column
            }
            if (str_contains($item, ' ON UPDATE CURRENT_TIMESTAMP') && preg_match('/^`(\w+)`/', $item, $m) === 1) {
                $item = str_replace(' ON UPDATE CURRENT_TIMESTAMP', '', $item);
                $after[] = "CREATE TRIGGER IF NOT EXISTS `trg_{$table}_{$m[1]}` AFTER UPDATE ON `$table` FOR EACH ROW "
                    . "WHEN NEW.`{$m[1]}` IS OLD.`{$m[1]}` BEGIN UPDATE `$table` SET `{$m[1]}` = NOW() WHERE rowid = NEW.rowid; END";
            }
            $item = (string) preg_replace(['/\bENUM\([^)]*\)/', '/ UNSIGNED\b/', '/\bDEFAULT CURRENT_TIMESTAMP\b/'], ['TEXT', '', 'DEFAULT (NOW())'], $item);
            // MariaDB compares case-insensitively; with the name this is noticeable.
            if ($table === 'mailboxes' && str_starts_with($item, '`name` ')) {
                $item .= ' COLLATE NOCASE';
            }
            $columns[] = $item;
        }

        return ["CREATE TABLE IF NOT EXISTS `$table` (\n    " . implode(",\n    ", $columns) . "\n)", ...$after];
    }
}
