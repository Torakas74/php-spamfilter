<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Cleans email HTML with HTMLPurifier for a safe and correct display.
 */
final class EmailSanitizer
{
    private static ?\HTMLPurifier $purifier = null;

    public static function sanitize(string $html): string
    {
        if (trim($html) === '') {
            return '';
        }

        // Include HTMLPurifier if not done yet
        if (self::$purifier === null) {
            $autoPhp = __DIR__ . '/../../vendor/ezyang/htmlpurifier/HTMLPurifier.auto.php';
            if (is_file($autoPhp)) {
                require_once $autoPhp;
            }

            if (class_exists('HTMLPurifier')) {
                $config = \HTMLPurifier_Config::createDefault();
                // Email-specific configuration
                $config->set('HTML.Doctype', 'HTML 4.01 Transitional');
                $config->set('URI.AllowedSchemes', ['http' => true, 'https' => true, 'mailto' => true]);
                // Set the link target to _blank by default
                $config->set('HTML.TargetBlank', true);

                self::$purifier = new \HTMLPurifier($config);
            }
        }

        if (self::$purifier !== null) {
            return self::$purifier->purify($html);
        }

        // Fallback in case the class unexpectedly could not be loaded
        return htmlspecialchars($html, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
