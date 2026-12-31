<?php

declare(strict_types=1);

namespace App\Support;

/** Program version and copyright line. The number is increased with every release. */
final class Version
{
    public const NUMBER = '1.0.0';
    public const AUTHOR = 'Torakas';
    private const FIRST_YEAR = 2026;

    public static function copyright(?int $year = null): string
    {
        $year ??= (int) date('Y');

        return '© ' . self::FIRST_YEAR . ($year > self::FIRST_YEAR ? '–' . $year : '') . ' ' . self::AUTHOR;
    }
}
