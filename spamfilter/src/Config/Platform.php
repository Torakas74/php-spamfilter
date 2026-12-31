<?php

declare(strict_types=1);

namespace App\Config;

/**
 * Capability detection: determines at run time what is available on the server.
 *
 * The code does NOT go by a fixed PHP version but by detected capabilities.
 * Each feature is disabled individually (with the reason shown in the
 * interface) instead of bringing the whole system to a halt.
 */
use App\Support\Lang;

final class Platform
{
    /** @var array<string,mixed>|null */
    private static ?array $caps = null;

    /** @return array<string,mixed> */
    public static function detect(): array
    {
        if (self::$caps !== null) {
            return self::$caps;
        }

        $imapExtension = extension_loaded('imap');
        // The native driver is only chosen if the required functions can actually be
        // called (not blocked via disable_functions).
        $imapNative = $imapExtension
            && function_exists('imap_open')
            && function_exists('imap_search')
            && function_exists('imap_fetchheader')
            && function_exists('imap_fetchbody');

        self::$caps = [
            'php_version'     => PHP_VERSION,
            'php_version_id'  => PHP_VERSION_ID,
            'imap_extension'  => $imapExtension,
            'imap_native'     => $imapNative,
            'imap_driver'     => $imapNative ? 'native' : 'pure',
            'intl'            => extension_loaded('intl'),
            'mbstring'        => extension_loaded('mbstring'),
            'openssl'         => extension_loaded('openssl'),
            'pdo'             => extension_loaded('pdo'),
            'pdo_mysql'       => extension_loaded('pdo_mysql'),
            'pdo_sqlite'      => extension_loaded('pdo_sqlite'),
            'dnsbl'           => function_exists('checkdnsrr'),
            'gecka_available' => class_exists(\Gecka\SpamFilter\SpamFilter::class),
            'byjg_available'  => class_exists(\ByJG\TextClassifier\BinaryClassifier::class),
            'custom_available'=> true,
            'mailer_available'=> class_exists(\PHPMailer\PHPMailer\PHPMailer::class),
            'qr_available'    => class_exists(\BaconQrCode\Renderer\Image\SvgImageBackEnd::class),
            'disable_functions'=> array_values(array_filter(
                array_map('trim', explode(',', (string) ini_get('disable_functions')))
            )),
        ];

        return self::$caps;
    }

    public static function cap(string $name, mixed $default = null): mixed
    {
        $caps = self::detect();

        return array_key_exists($name, $caps) ? $caps[$name] : $default;
    }

    public static function imapDriver(): string
    {
        return (string) self::cap('imap_driver', 'pure');
    }

    /**
     * List of check points for the status page.
     *
     * @return array<int,array{name:string,ok:bool,value:string,note:string}>
     */
    public static function summary(): array
    {
        $caps = self::detect();
        $rows = [];

        $rows[] = [
            'name'  => Lang::t('php_version', 'PHP-Version'),
            'ok'    => PHP_VERSION_ID >= 80200,
            'value' => PHP_VERSION,
            'note'  => PHP_VERSION_ID >= 80200
                ? Lang::t('fulfilled', 'fulfilled')
                : Lang::t('php_82_required', 'PHP 8.2 or newer is required'),
        ];

        $rows[] = [
            'name'  => Lang::t('ext_imap', 'ext-imap'),
            'ok'    => (bool) $caps['imap_extension'],
            'value' => $caps['imap_extension'] ? Lang::t('present', 'present') : Lang::t('missing', 'missing'),
            'note'  => !$caps['imap_extension']
                ? Lang::t('imap_not_core_php84', 'no longer in core as of PHP 8.4; pure PHP driver is used')
                : ($caps['imap_native']
                    ? Lang::t('imap_native_active', 'native IMAP driver active')
                    : Lang::t('imap_extension_locked', 'Extension loaded, but required functions are blocked (disable_functions) – pure PHP driver is used')),
        ];

        $rows[] = [
            'name'  => Lang::t('ext_intl', 'ext-intl'),
            'ok'    => (bool) $caps['intl'],
            'value' => $caps['intl'] ? Lang::t('present', 'present') : Lang::t('missing', 'missing'),
            'note'  => $caps['intl']
                ? Lang::t('gecka_backend_possible', 'gecka backend and IDN normalization possible')
                : Lang::t('gecka_backend_missing', 'gecka backend omitted; Bayes fallback to byjg or custom'),
        ];

        $rows[] = [
            'name'  => Lang::t('ext_openssl', 'ext-openssl'),
            'ok'    => (bool) $caps['openssl'],
            'value' => $caps['openssl'] ? Lang::t('present', 'present') : Lang::t('missing', 'missing'),
            'note'  => $caps['openssl'] ? Lang::t('encryption_security', 'Encryption, passkeys & secure connections') : Lang::t('limited_security', 'Limited security'),
        ];

        $rows[] = [
            'name'  => Lang::t('ext_phar', 'ext-phar'),
            'ok'    => extension_loaded('phar'),
            'value' => extension_loaded('phar') ? Lang::t('present', 'present') : Lang::t('missing', 'missing'),
            'note'  => extension_loaded('phar') ? Lang::t('archive_processing_active', 'Archive processing active') : Lang::t('no_archive_processing', 'No Phar/Zip archives can be unpacked directly'),
        ];

        $hasGnupg = extension_loaded('gnupg') || function_exists('gnupg_init') || self::findGpgBinary() !== null;
        $rows[] = [
            'name'  => Lang::t('gnupg', 'GnuPG'),
            'ok'    => $hasGnupg,
            'value' => $hasGnupg ? Lang::t('present', 'present') : Lang::t('missing', 'missing'),
            'note'  => $hasGnupg ? Lang::t('gpg_present', 'GnuPG extension or GPG binary active') : Lang::t('gpg_missing', 'Signed official SpamAssassin updates cannot be verified directly via GPG'),
        ];

        $driver = Config::isSqlite() ? 'pdo_sqlite' : 'pdo_mysql';
        $rows[] = [
            'name'  => 'ext-' . $driver,
            'ok'    => (bool) $caps[$driver],
            'value' => $caps[$driver] ? Lang::t('present', 'present') : Lang::t('missing', 'missing'),
            'note'  => $caps[$driver] ? Lang::t('db_access_possible', 'Database access possible') : Lang::t('db_required', 'Operation without database not possible'),
        ];

        $rows[] = [
            'name'  => Lang::t('ext_curl', 'ext-curl'),
            'ok'    => extension_loaded('curl'),
            'value' => extension_loaded('curl') ? Lang::t('present', 'present') : Lang::t('missing', 'missing'),
            'note'  => extension_loaded('curl') ? Lang::t('http_possible', 'HTTP requests (live APIs, updates) possible') : Lang::t('no_http', 'No external HTTP requests'),
        ];

        $rows[] = [
            'name'  => Lang::t('ext_zip', 'ext-zip'),
            'ok'    => extension_loaded('zip'),
            'value' => extension_loaded('zip') ? Lang::t('present', 'present') : Lang::t('missing', 'missing'),
            'note'  => extension_loaded('zip') ? Lang::t('zip_possible', 'ZIP rule archives can be unpacked') : Lang::t('no_zip', 'No ZIP archives'),
        ];

        $rows[] = [
            'name'  => Lang::t('ext_bcmath', 'ext-bcmath'),
            'ok'    => extension_loaded('bcmath'),
            'value' => extension_loaded('bcmath') ? Lang::t('present', 'present') : Lang::t('missing', 'missing'),
            'note'  => extension_loaded('bcmath') ? Lang::t('math_precision', 'Mathematical precision for Bayes/scores') : Lang::t('standard_precision', 'Standard precision'),
        ];

        $rows[] = [
            'name'  => Lang::t('checkdnsrr', 'checkdnsrr()'),
            'ok'    => (bool) $caps['dnsbl'],
            'value' => $caps['dnsbl'] ? Lang::t('present', 'present') : Lang::t('missing', 'missing'),
            'note'  => $caps['dnsbl'] ? Lang::t('dnsbl_possible', 'DNSBL queries possible') : Lang::t('dnsbl_not_evaluated', 'DNSBL is not evaluated'),
        ];

        $rows[] = [
            'name'  => Lang::t('bayes_backend_gecka', 'Bayes-Backend gecka'),
            'ok'    => (bool) $caps['gecka_available'],
            'value' => $caps['gecka_available'] ? Lang::t('installed', 'installed') : Lang::t('not_installed', 'not installed'),
            'note'  => $caps['gecka_available']
                ? Lang::t('lang_background_tables', 'Language background tables available')
                : 'composer require gecka/spamfilter:^1.0',
        ];

        $rows[] = [
            'name'  => Lang::t('bayes_backend_byjg', 'Bayes-Backend byjg'),
            'ok'    => (bool) $caps['byjg_available'],
            'value' => $caps['byjg_available'] ? Lang::t('installed', 'installed') : Lang::t('not_installed', 'not installed'),
            'note'  => $caps['byjg_available']
                ? Lang::t('robinson_fisher_available', 'Robinson-Fisher available')
                : Lang::t('byjg_optional', 'optional, only from PHP 8.3'),
        ];

        $rows[] = [
            'name'  => Lang::t('phpmailer', 'PHPMailer'),
            'ok'    => (bool) $caps['mailer_available'],
            'value' => $caps['mailer_available'] ? Lang::t('installed', 'installed') : Lang::t('not_installed', 'not installed'),
            'note'  => $caps['mailer_available']
                ? Lang::t('smtp_shipping_possible', 'SMTP shipping for report and emergency access')
                : Lang::t('smtp_fallback', 'Daily report and emergency mail via mail() or IMAP-APPEND'),
        ];

        return $rows;
    }

    private static function findGpgBinary(): ?string
    {
        $binaries = ['gpg', 'gpg.exe', 'gpgv', 'gpgv.exe'];
        $paths = explode(PATH_SEPARATOR, getenv('PATH') ?: '');
        foreach ($paths as $path) {
            foreach ($binaries as $bin) {
                if (is_file($path . DIRECTORY_SEPARATOR . $bin)) {
                    return $path . DIRECTORY_SEPARATOR . $bin;
                }
            }
        }
        return null;
    }
}
