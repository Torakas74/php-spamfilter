<?php

declare(strict_types=1);

namespace App\Config;

use App\Support\Lang;

/**
 * What a user sets differently from the global defaults. Only the difference is
 * stored: without an entry the user keeps following the admin.
 */
final class UserSettings
{
    public const LISTS = ['heuristic.keywords', 'heuristic.shorteners', 'heuristic.suspicious_mailers'];
    public const CATEGORIES = 'heuristic.phishing_categories';

    /** Everything else remains the admin's business. */
    public const KEYS = [
        'app_locale', 'notify.new_device', 'sa.enabled', 'sa.required_score', 'mailview.show_target', 'whitelist_require_auth',
        'heuristic.keywords', 'heuristic.shorteners', 'heuristic.suspicious_mailers', 'heuristic.phishing_categories',
    ];

    /** @return array<string,string> */
    public static function all(int $userId): array
    {
        $values = [];
        foreach (Database::fetchAll('SELECT `key`, `value` FROM `user_settings` WHERE `user_id` = ?', [$userId]) as $row) {
            if (in_array($row['key'], self::KEYS, true)) {
                $values[(string) $row['key']] = (string) $row['value'];
            }
        }

        return $values;
    }

    /** null restores the global default. */
    public static function set(int $userId, string $key, ?string $value): void
    {
        if ($userId <= 0 || !in_array($key, self::KEYS, true)) {
            return;
        }
        if ($value === null) {
            Database::execute('DELETE FROM `user_settings` WHERE `user_id` = ? AND `key` = ?', [$userId, $key]);

            return;
        }
        Database::execute(
            'INSERT INTO `user_settings` (`user_id`, `key`, `value`) VALUES (?, ?, ?) '
            . Database::onConflict(['user_id', 'key']) . '`value` = ?',
            [$userId, $key, $value, $value]
        );
    }

    /**
     * Runs $fn with the settings and language of this user, e.g. while processing
     * their mailboxes. 0 means: the global defaults.
     */
    public static function runAs(int $userId, callable $fn): mixed
    {
        $values = $userId > 0 ? self::all($userId) : [];
        $previous = Lang::current();
        Lang::useLocale($values['app_locale'] ?? Lang::systemLocale());
        try {
            return Settings::withOverrides($values, $fn);
        } finally {
            Lang::useLocale($previous);
        }
    }

    /** @return array<int,string> a list from a text field, of reasonable size */
    public static function parseList(string $text): array
    {
        $lines = array_filter(array_map(static fn (string $line): string => mb_substr(trim($line), 0, 500), explode("\n", $text)), static fn (string $line): bool => $line !== '');

        return array_slice(array_values($lines), 0, 500);
    }

    /** @return array<string,array<int,string>> from lines "Category: Word1 | Word2" */
    public static function parseCategories(string $text): array
    {
        $categories = [];
        foreach (self::parseList($text) as $line) {
            [$category, $words] = array_pad(explode(':', $line, 2), 2, '');
            $words = array_values(array_filter(array_map('trim', explode('|', $words))));
            if (trim($category) !== '' && $words !== []) {
                $categories[trim($category)] = $words;
            }
        }

        return $categories;
    }

    /** @param array<int|string,mixed> $categories */
    public static function formatCategories(array $categories): string
    {
        $lines = [];
        foreach ($categories as $category => $words) {
            if (is_array($words)) {
                $lines[] = $category . ': ' . implode(' | ', $words);
            }
        }

        return implode("\n", $lines);
    }
}
