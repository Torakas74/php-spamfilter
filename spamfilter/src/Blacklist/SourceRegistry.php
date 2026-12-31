<?php

declare(strict_types=1);

namespace App\Blacklist;

use App\Config\Settings;
use App\Support\Lang;
use App\Support\Logger;

/**
 * Registry of all external data sources.
 *
 * Each source is just a piece of configuration – new sources need no additional
 * code. Updating happens only in the daily list update, never in the
 * 15-minute run.
 */
final class SourceRegistry
{
    /**
     * @return array<string,array<string,mixed>>
     */
    public static function all(): array
    {
        $all = [
            'spamhaus_drop' => [
                'url'      => 'https://www.spamhaus.org/drop/drop.txt',
                'kind'     => 'cidr',
                'target'   => 'sender_ip',
                'points'   => 4,
                'enabled'  => true,
                'label'    => Lang::t('spamhaus_drop_label', 'Spamhaus DROP (kompromittierte Netze)'),
                'license'  => Lang::t('spamhaus_license', 'Spamhaus-Nutzungsbedingungen beachten'),
            ],
            'openphish' => [
                'url'      => 'https://openphish.com/feed.txt',
                'kind'     => 'url',
                'target'   => 'link',
                'points'   => 5,
                'enabled'  => true,
                'label'    => Lang::t('openphish_label', 'OpenPhish (bekannte Phishing-URLs)'),
                'license'  => Lang::t('community_feed_license', 'Community-Feed, kostenlos'),
            ],
            'tor_exit' => [
                'url'      => 'https://check.torproject.org/torbulkexitlist',
                'kind'     => 'ip',
                'target'   => 'sender_ip',
                'points'   => 2,
                'enabled'  => true,
                'label'    => Lang::t('tor_exit_label', 'Tor-Exit-Knoten'),
                'license'  => Lang::t('free_license', 'frei'),
            ],
            'disposable_domains' => [
                'url'      => 'https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/master/disposable_email_blocklist.conf',
                'kind'     => 'domain',
                'target'   => 'sender_domain',
                'points'   => 3,
                'enabled'  => true,
                'label'    => Lang::t('disposable_domains_label', 'Wegwerf-Mail-Domains'),
                'license'  => Lang::t('free_license', 'frei'),
            ],
            'blocklist_de' => [
                'url'      => 'https://lists.blocklist.de/lists/all.txt',
                'kind'     => 'ip',
                'target'   => 'sender_ip',
                'points'   => 1,
                'enabled'  => true,
                'label'    => Lang::t('blocklist_de_label', 'blocklist.de (deutsch, schwaches Signal)'),
                'license'  => Lang::t('free_license_de', 'kostenlos'),
            ],
            'tranco' => [
                'url'      => 'https://tranco-list.eu/top-1m.csv.zip',
                'kind'     => 'ranked_domain',
                'target'   => 'sender_domain',
                'points'   => 1,
                'enabled'  => false,
                'label'    => Lang::t('tranco_label', 'Tranco Top-1M (Beliebtheitsbaseline)'),
                'license'  => Lang::t('tranco_license', 'enthält CC-BY-NC-Anteile – für kommerzielle Nutzung Vorsicht'),
            ],
            'urlhaus' => [
                // The loader replaces {key} with the auth key. Deliberately the host list:
                // the full URL exports are around 40 MB and take several minutes to load on
                // shared hosting.
                'url'      => 'https://urlhaus-api.abuse.ch/v2/files/exports/{key}/hostfile.txt',
                'kind'     => 'hostfile',
                'target'   => 'link',
                'points'   => 5,
                'enabled'  => false,
                'label'    => Lang::t('urlhaus_label', 'abuse.ch URLhaus (benötigt Auth Key seit 21.10.2026)'),
                'license'  => Lang::t('urlhaus_license', 'kostenloser Account nötig'),
            ],
            'phishing_database' => [
                'url'      => 'https://phish.co.za/latest/phishing-links-ACTIVE.txt',
                'fallback_urls' => ['https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE/phishing-links-ACTIVE1.txt'],
                'kind'     => 'url',
                'target'   => 'link',
                'points'   => 5,
                'enabled'  => true,
                'label'    => Lang::t('phishing_database_label', 'Phishing.Database (Community-Blocklist)'),
                'license'  => Lang::t('open_source_license', 'Open Source'),
            ],
        ];


        return $all;
    }

    /** @return array<string,mixed>|null */
    public static function get(string $name): ?array
    {
        $all = self::all();
        $source = $all[$name] ?? null;

        if ($source === null) {
            Logger::warning('log.source_missing', ['name' => $name]);
        }

        return $source;
    }

    /**
     * Sources that are enabled – both in the registry and in the settings
     * (the setting wins).
     *
     * @return array<string,array<string,mixed>>
     */
    public static function enabled(): array
    {
        $result = [];
        foreach (self::all() as $name => $config) {
            $override = \App\Config\Settings::getString('sources.' . $name . '.enabled', '');
            $enabled = $override === '' ? (bool) $config['enabled'] : ($override === '1' || $override === 'true');
            if ($enabled) {
                $result[$name] = $config;
            }
        }

        Logger::debug('log.sources_enabled', ['count' => count($result)]);

        return $result;
    }

    public static function points(string $name, int $default): int
    {
        $value = Settings::getInt('sources.' . $name . '.points', $default);

        Logger::debug('log.source_points', ['name' => $name, 'value' => $value, 'default' => $default]);

        return $value;
    }
}
