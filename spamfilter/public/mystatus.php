<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Blacklist\SourceLoader;
use App\Blacklist\SourceRegistry;
use App\Config\Config;
use App\Config\Settings;
use App\Config\UserSettings;
use App\Security\Access;
use App\Security\Auth;
use App\Support\Lang;
use App\Support\Page;
use App\Support\Template;

// Read-only; the detailed page (status.php) belongs to the admin.
Page::requireMailboxUser();

$heartbeat = json_decode((string) @file_get_contents(Config::storage('heartbeat.json')), true);
$saStatus = json_decode((string) @file_get_contents(Config::storage('sa-rules/status.json')), true);

$lists = [];
foreach (SourceRegistry::all() as $name => $source) {
    $setting = 'sources.' . $name . '.enabled';
    if (Settings::getString($setting, '') === '' ? (bool) $source['enabled'] : Settings::getBool($setting)) {
        $lists[] = ['label' => (string) $source['label'], 'age' => SourceLoader::age($name)];
    }
}

// The user's preferences apply exactly as the cron run applies them.
$mailboxes = UserSettings::runAs(Auth::userId(), static function (): array {
    $rows = [];
    foreach (Access::mailboxes() as $mailbox) {
        $rows[] = $mailbox + [
            'rule_count' => count(array_filter(Access::rulesFor((int) $mailbox['id']), static fn (array $rule): bool => (int) ($rule['active'] ?? 1) === 1)),
            'uses_sa'    => (int) ($mailbox['sa_enabled'] ?? Settings::getInt('sa.enabled', 0)) === 1,
            'uses_dnsbl' => Settings::getBool('use_dnsbl', true) && (int) $mailbox['use_dnsbl'] === 1,
        ];
    }

    return $rows;
});

Page::render(Lang::t('status', 'Status'), Template::render('mystatus', [
    'lastRun'   => (int) (is_array($heartbeat) ? ($heartbeat['timestamp'] ?? 0) : 0),
    'mailboxes' => $mailboxes,
    'urlscan'   => Settings::getString('sources.urlscan.key', '') !== '',
    'lists'     => $lists,
    'channels'  => is_array($saStatus) ? ($saStatus['channels'] ?? []) : [],
]));
