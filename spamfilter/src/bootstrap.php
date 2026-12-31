<?php

declare(strict_types=1);

/**
 * Common entry point for web and CLI.
 *
 * - autoloading (Composer, otherwise a minimal PSR-4 fallback)
 * - error handling: nothing to the outside, everything into the log
 * - time zone, session configuration
 */

define('APP_START', microtime(true));
define('APP_ROOT', __DIR__ . '/..');

$vendorAutoload = APP_ROOT . '/vendor/autoload.php';
if (is_file($vendorAutoload)) {
    require $vendorAutoload;
} else {
    spl_autoload_register(static function (string $class): void {
        if (!str_starts_with($class, 'App\\')) {
            return;
        }
        $relative = str_replace('\\', '/', substr($class, 4));
        $file = APP_ROOT . '/src/' . $relative . '.php';
        if (is_file($file)) {
            require $file;
        }
    });
}

use App\Config\Config;
use App\Security\Auth;
use App\Support\Lang;
use App\Support\Logger;
use App\Support\Migration;

error_reporting(E_ALL);
$debug = Config::bool('APP_DEBUG', false);
ini_set('display_errors', $debug ? '1' : '0');
ini_set('log_errors', '1');

date_default_timezone_set(Config::timezone());
Logger::configure(Config::storage('logs'));
Migration::runAll();

if (PHP_SAPI !== 'cli') {
    Auth::startSession();
}
try {
    // Cron runs on the command line also log in the configured language.
    Lang::init();
} catch (\Throwable) {
    // Not set up yet: the default language stays.
}
if (PHP_SAPI !== 'cli' && isset($_GET['lang']) && is_string($_GET['lang'])) {
    // Only the signed-in admin changes the language permanently for everyone (logs included).
    Lang::setLocale($_GET['lang'], Auth::isAdmin());
    if (!Auth::isAdmin() && Auth::isAuthenticated() && Lang::current() === $_GET['lang']) {
        \App\Config\UserSettings::set((int) Auth::userId(), 'app_locale', $_GET['lang']);
    }
}

/** Logs an unhandled exception and ends the script. */
set_exception_handler(static function (Throwable $e): void {
    Logger::error('log.unhandled_exception', ['error' => $e->getMessage(),
        'type'    => $e::class,
        'file'    => basename($e->getFile()) . ':' . $e->getLine(),
        'trace'   => $e->getTraceAsString(),
    ]);

    if (PHP_SAPI === 'cli') {
        fwrite(STDERR, sprintf(\App\Support\Lang::t('x.error', 'Error: %s'), $e->getMessage()) . PHP_EOL);
        exit(1);
    }

    if (!headers_sent()) {
        http_response_code(500);
    }
    $debug = Config::bool('APP_DEBUG', false);
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        . '<title>' . Lang::t('error', 'Error') . '</title></head><body style="font-family:sans-serif;padding:2rem">'
        . '<h1>' . Lang::t('error', 'An error occurred') . '</h1>'
        . '<p>' . Lang::t('form_expired', 'The operation was cancelled. Please try again.') . '</p>';
    if ($debug) {
        echo '<div style="background:#fee2e2;border:1px solid #ef4444;padding:1rem;margin-top:1rem;border-radius:6px;overflow:auto">'
            . '<strong>Debug error details:</strong><br>'
            . htmlspecialchars($e->getMessage(), ENT_QUOTES) . '<br><br>'
            . '<pre style="font-size:12px">' . htmlspecialchars($e->getTraceAsString(), ENT_QUOTES) . '</pre>'
            . '</div>';
    }
    echo '<p style="color:#666">Error ID: ' . htmlspecialchars(substr(sha1($e->getMessage() . $e->getFile()), 0, 12), ENT_QUOTES) . '</p>'
        . '</body></html>';
    exit(1);
});

set_error_handler(static function (int $severity, string $message, string $file = '', int $line = 0): bool {
    if ((error_reporting() & $severity) === 0) {
        return false;
    }
    Logger::warning('log.php_notice', ['error' => $message, 'file' => basename($file) . ':' . $line]);

    return true;
});
