<?php

declare(strict_types=1);

namespace App\Spam\SA;

use App\Config\Config;
use App\Config\Settings;

/**
 * Loads the official SpamAssassin rule set from the .cf files.
 */
final class CoreRuleSet
{
    /** @var array<string,ConfigParser> rules per file state, so that a cron run parses only once */
    private static array $cache = [];

    /**
     * Tries to find the SpamAssassin rules directory automatically.
     */
    public static function detectRulesDir(): ?string
    {
        $custom = (string) Settings::getString('sa.rules_dir', '');
        if ($custom !== '' && is_dir($custom)) {
            return $custom;
        }

        // Search relative paths starting from the project
        $candidates = [
            __DIR__ . '/../../../../spamassassin-trunk/rules',
        ];

        foreach ($candidates as $dir) {
            $real = realpath($dir);
            if ($real !== false && is_dir($real)) {
                return $real;
            }
        }

        return null;
    }

    /**
     * The rule files to load, in SpamAssassin's order.
     *
     * A downloaded update is a complete rule set and newer than the shipped
     * directory; the latter is then not used in addition.
     *
     * @return array<int,string>
     */
    public static function ruleFiles(?string $rulesDir = null): array
    {
        $downloaded = [];
        $storage = Config::storage('sa-rules');
        if (is_dir($storage)) {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($storage, \FilesystemIterator::SKIP_DOTS)
            );
            foreach ($iterator as $file) {
                if ($file->isFile() && $file->getExtension() === 'cf') {
                    $downloaded[] = $file->getPathname();
                }
            }
            sort($downloaded, SORT_STRING);
        }

        $complete = in_array('50_scores.cf', array_map('basename', $downloaded), true);
        $files = [];
        if (!$complete) {
            $rulesDir ??= self::detectRulesDir();
            if ($rulesDir !== null && is_dir($rulesDir)) {
                $files = glob($rulesDir . '/*.cf') ?: [];
                sort($files, SORT_STRING);
            }
        }
        $files = array_merge($files, $downloaded);

        // User-defined additional rule file from the settings last, so that it wins.
        $custom = (string) Settings::getString('sa.rules_file', '');
        if ($custom !== '' && is_file($custom)) {
            $files[] = $custom;
        }

        return $files;
    }

    /**
     * Creates a prepared ConfigParser including the plugins whose functions this port
     * replicates.
     */
    public static function createParser(?string $rulesDir = null): ConfigParser
    {
        $files = self::ruleFiles($rulesDir);
        $key = '';
        foreach ($files as $file) {
            $key .= $file . '|' . filemtime($file) . '|' . filesize($file) . ';';
        }
        $key = md5($key);
        if (isset(self::$cache[$key])) {
            return self::$cache[$key];
        }

        $plugins = [];
        foreach (['ReplaceTags', 'FreeMail', 'HTMLEval', 'HeaderEval', 'BodyEval', 'MIMEEval', 'MIMEHeader',
            'RelayEval', 'URIEval', 'DNSEval', 'Bayes', 'VBounce', 'SPF', 'DKIM', 'WLBLEval'] as $plugin) {
            $plugins[] = 'Mail::SpamAssassin::Plugin::' . $plugin;
        }

        $parser = new ConfigParser($plugins, '4.000004');
        foreach ($files as $file) {
            $parser->parseFile($file);
        }

        return self::$cache[$key] = $parser;
    }
}
