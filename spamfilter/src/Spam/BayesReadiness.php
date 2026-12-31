<?php

declare(strict_types=1);

namespace App\Spam;

/**
 * From when on a Bayes model may take part in the rating.
 *
 * The total alone is not enough: if only spam was learned, every message looks
 * like spam to the model.
 */
final class BayesReadiness
{
    public const MIN_TOTAL = 30;
    public const MIN_PER_CLASS = 10;

    public static function isReady(int $spam, int $ham): bool
    {
        return $spam + $ham >= self::MIN_TOTAL && min($spam, $ham) >= self::MIN_PER_CLASS;
    }
}
