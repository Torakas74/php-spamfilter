<?php

declare(strict_types=1);

namespace App\Spam;

/**
 * Wildcard patterns for address and domain rules.
 *
 * Syntax:
 *   *  or  %     any string (also empty)
 *   ?            exactly one character
 *   \            escapes the next character
 *   everything else literally – including "_" (in SQL LIKE "_" would be a
 *                placeholder, which would wrongly match addresses such as
 *                info_kunde@example.com)
 *
 * A match is always a full match, except with `field` = subject/body, where a
 * substring is searched for.
 */
final class PatternMatcher
{
    public const SPECIFICITY_EXACT_ADDRESS  = 100;
    public const SPECIFICITY_ADDRESS_PATTERN = 80;
    public const SPECIFICITY_EXACT_DOMAIN   = 60;
    public const SPECIFICITY_DOMAIN_PATTERN = 40;
    public const SPECIFICITY_KEYWORD        = 20;

    /**
     * Translates a pattern into a regular expression.
     * Returns null if the pattern is invalid.
     */
    public static function toRegex(string $pattern, bool $anchored = true): ?string
    {
        $pattern = trim($pattern);
        if ($pattern === '') {
            return null;
        }

        $regex = '';
        $length = strlen($pattern);
        for ($i = 0; $i < $length; $i++) {
            $char = $pattern[$i];
            if ($char === '\\' && $i + 1 < $length) {
                $i++;
                $regex .= preg_quote($pattern[$i], '~');
                continue;
            }
            if ($char === '*' || $char === '%') {
                $regex .= '.*';
                continue;
            }
            if ($char === '?') {
                $regex .= '.';
                continue;
            }
            $regex .= preg_quote($char, '~');
        }

        return $anchored ? '~^' . $regex . '$~iu' : '~' . $regex . '~iu';
    }

    public static function matches(string $pattern, string $value, bool $anchored = true): bool
    {
        $regex = self::toRegex($pattern, $anchored);
        if ($regex === null) {
            return false;
        }

        return preg_match($regex, $value) === 1;
    }

    /**
     * Checks a pattern against a list of values.
     *
     * @param array<int,string> $values
     */
    public static function matchesAny(string $pattern, array $values, bool $anchored = true): bool
    {
        foreach ($values as $value) {
            if (self::matches($pattern, $value, $anchored)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Determines the specificity of a pattern (see the constants).
     */
    public static function specificity(string $pattern): int
    {
        $pattern = trim($pattern);
        $hasWildcard = str_contains($pattern, '*') || str_contains($pattern, '%') || str_contains($pattern, '?');

        // Domain patterns (e.g. "gmx.de" or "*.gmx.de") – also when written in address
        // form with "@" ("*@gmx.de", "*@*.gmx.de"): there is only a placeholder before
        // the @, no local part.
        [$local, $domain] = array_pad(explode('@', $pattern, 2), 2, '');
        $local = trim($local);
        $domain = trim($domain);

        if ($domain === '' || $local === '' || in_array($local, ['*', '%'], true)) {
            // Domain pattern: without @ the whole expression is the domain ("*.gmx.de");
            // with @ only a placeholder in the local part ("*@gmx.de") or no local part at
            // all ("@gmx.de").
            $domainText = $domain !== '' ? $domain : $local;
            $domainHasWildcard = str_contains($domainText, '*')
                || str_contains($domainText, '%')
                || str_contains($domainText, '?');

            return $domainHasWildcard
                ? self::SPECIFICITY_DOMAIN_PATTERN
                : self::SPECIFICITY_EXACT_DOMAIN;
        }

        // Address pattern with a real local part ("info-*@gmx.de").
        return $hasWildcard ? self::SPECIFICITY_ADDRESS_PATTERN : self::SPECIFICITY_EXACT_ADDRESS;
    }

    /**
     * Checks a pattern for validity.
     */
    public static function isValid(string $pattern): bool
    {
        if (trim($pattern) === '') {
            return false;
        }
        $regex = self::toRegex($pattern);
        if ($regex === null) {
            return false;
        }

        return @preg_match($regex, '') !== false;
    }

    /**
     * Converts a domain-specific value into the form the pattern expects.
     * A pattern without @ counts as a domain pattern (*@domain).
     */
    public static function normalizeValue(string $value, string $field): string
    {
        $value = trim(mb_strtolower($value, 'UTF-8'));

        if ($field === 'from_domain') {
            return $value;
        }

        return $value;
    }

    /**
     * Adapts a pattern to a field: domain rules without @ get a "*@" in front, so
     * that they apply to the full address. For the field "from_domain" the pattern
     * is reduced by "@" and to the domain if it was written as an address pattern.
     */
    public static function patternForField(string $pattern, string $field): string
    {
        $pattern = trim($pattern);
        if ($field === 'from_domain') {
            // "gmx.de" stays; "*@gmx.de" becomes "gmx.de"; "*.gmx.de" stays.
            if (str_contains($pattern, '@')) {
                $pattern = (string) substr($pattern, strrpos($pattern, '@') + 1);
            }

            return $pattern;
        }

        // Subject and text are not addresses: the pattern stays as it is.
        if ($field !== 'from_email') {
            return $pattern;
        }

        if (!str_contains($pattern, '@') && $pattern !== '') {
            return '*@' . $pattern;
        }

        return $pattern;
    }
}
