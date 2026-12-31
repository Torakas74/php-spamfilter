<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Simple multi-language support (i18n).
 */
final class Lang
{
    private static string $locale = 'de';
    /** Language of the installation: for the system log and as the default. */
    private static string $system = 'de';
    private static array $translations = [];
    private static array $availableLanguages = [];

    public static function init(): void
    {
        $langDir = dirname(__DIR__) . '/Lang';
        $files = glob($langDir . '/*.php');
        if ($files === false) {
            return;
        }

        foreach ($files as $file) {
            $langCode = basename($file, '.php');
            $data = require $file;
            self::$translations[$langCode] = $data['translations'];
            self::$availableLanguages[$langCode] = [
                'native_name' => $data['native_name'],
                'english_name' => $data['english_name']
            ];
        }

        // Alphabetical order by native language name
        uasort(self::$availableLanguages, function ($a, $b) {
            return strcasecmp($a['native_name'], $b['native_name']);
        });

        try {
            $system = \App\Config\Settings::getString('app_locale', 'de');
        } catch (\Throwable) {
            $system = 'de';
        }
        if (isset(self::$translations[$system])) {
            self::$system = $system;
        }

        // Initialise the locale: the choice of this session takes precedence over the stored one.
        try {
            $savedLocale = $_SESSION['app_locale'] ?? \App\Config\Settings::getString('app_locale', 'de');
        } catch (\Throwable) {
            $savedLocale = 'de';
        }
        if (isset(self::$translations[$savedLocale])) {
            self::$locale = $savedLocale;
        }
    }

    /** Switches the language for this call only, without storing anything. */
    public static function useLocale(string $locale): void
    {
        if (isset(self::$translations[$locale])) {
            self::$locale = $locale;
        }
    }

    public static function setLocale(string $locale, bool $persist = true): void
    {
        if (isset(self::$translations[$locale])) {
            self::$locale = $locale;
            if ($persist) {
                \App\Config\Settings::set('app_locale', $locale);
                self::$system = $locale;
            }
            if (session_status() === PHP_SESSION_ACTIVE) {
                $_SESSION['app_locale'] = $locale;
            }
        }
    }

    public static function getLocale(): string
    {
        // 1. session
        if (session_status() === PHP_SESSION_ACTIVE && isset($_SESSION['app_locale'])) {
            $locale = $_SESSION['app_locale'];
            if (isset(self::$translations[$locale])) {
                self::$locale = $locale;
                return self::$locale;
            }
        }

        // 2. settings (database). The installer loads this class only.
        try {
            $savedLocale = \App\Config\Settings::getString('app_locale', '');
        } catch (\Throwable) {
            $savedLocale = '';
        }
        if ($savedLocale !== '' && isset(self::$translations[$savedLocale])) {
            self::$locale = $savedLocale;
            return self::$locale;
        }

        return self::$locale;
    }

    /** The language currently in use, without looking into session or database. */
    public static function current(): string
    {
        return self::$locale;
    }

    public static function systemLocale(): string
    {
        return self::$system;
    }

    /** Translation in the language of the installation, independent of the user. */
    public static function system(string $key): string
    {
        return self::$translations[self::$system][$key] ?? $key;
    }

    public static function getAvailableLanguages(): array
    {
        return self::$availableLanguages;
    }

    /** @return array<int,string> the text in all language files */
    public static function all(string $key): array
    {
        if (self::$translations === []) {
            foreach (glob(dirname(__DIR__) . '/Lang/*.php') ?: [] as $file) {
                self::$translations[basename($file, '.php')] = (require $file)['translations'];
            }
        }

        return array_values(array_unique(array_filter(array_column(self::$translations, $key))));
    }

    public static function t(string $key, string $default = ''): string
    {
        return self::$translations[self::$locale][$key] ?? ($default !== '' ? $default : $key);
    }
}
