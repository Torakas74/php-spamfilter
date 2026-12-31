<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Security\Access;
use App\Blacklist\SourceLoader;
use App\Blacklist\SourceRegistry;
use App\Config\Config;
use App\Config\Platform;
use App\Config\Settings;
use App\Cron\JobRunner;
use App\Cron\WebCron;
use App\Security\Csrf;
use App\Spam\BayesClassifier;
use App\Spam\SA\RuleKey;
use App\Support\Audit;
use App\Support\CleanupChecklist;
use App\Support\Lang;
use App\Support\Page;
use App\Support\Request;
use App\Support\SelfTest;
use App\Support\Template;

Page::requireAdmin();

$testResults = null;

if (Request::isPost() && Csrf::checkRequest() && (string) Request::post('action', '') === 'selftest') {
    set_time_limit(120);
    $testResults = SelfTest::run();
}

if (Request::isPost() && (string) Request::post('action', '') === 'cleanup_delete') {
    if (!Csrf::checkRequest()) {
        Request::flash('error', Lang::t('security_check_failed', 'Security check failed – please reload the page and try again.'));
    } else {
        $deletePath = (string) Request::post('path', '');
        $result = CleanupChecklist::delete(Config::appPath(), CleanupChecklist::items(), $deletePath);
        Request::flash($result['ok'] ? 'ok' : 'error', $result['message']);
    }
    Request::redirect('status.php#aufraeumen');
}

if (Request::isPost() && (string) Request::post('action', '') === 'cron_run') {
    if (!Csrf::checkRequest()) {
        Request::flash('error', Lang::t('security_check_failed', 'Security check failed – please reload the page and try again.'));
    } else {
        $job = (string) Request::post('job', '');
        if (!WebCron::isValidJob($job)) {
            Request::flash('error', Lang::t('unknown_cronjob', 'Unknown cronjob.'));
        } else {
            @ignore_user_abort(true);
            @set_time_limit(0);
            WebCron::noteTrigger($job, 'admin');
            $result = JobRunner::run($job);
            Audit::log('cron.admin', 'job', $job, ['ok' => $result['ok'], 'summary' => $result['summary']]);
            Request::flash($result['ok'] ? 'ok' : 'error', sprintf(Lang::t('cronjob_summary', 'Cronjob "%s": %s'), $job, $result['summary']));
        }
    }
    Request::redirect('status.php#cronjobs');
}

if (Request::isPost() && in_array(Request::post('action', ''), ['key_check', 'key_replace'], true)) {
    if (!Csrf::checkRequest()) {
        Request::flash('error', Lang::t('security_check_failed', 'Security check failed – please reload the page and try again.'));
    } elseif (Request::post('action') === 'key_check') {
        $check = RuleKey::check();
        Audit::log('sa_key.check', 'file', 'sa-update-pubkey.asc', ['state' => $check['state']]);
    } else {
        $result = RuleKey::replace((string) Request::post('sha256', ''), Request::post('confirm_foreign') === '1');
        Audit::log('sa_key.replace', 'file', 'sa-update-pubkey.asc', ['result' => $result]);
        $messages = [
            'ok'           => Lang::t('key_replaced', 'The key file has been replaced.'),
            'unreachable'  => Lang::t('key_unreachable', 'The official key could not be retrieved.'),
            'changed'      => Lang::t('key_changed_meanwhile', 'The remote key differs from the checked one – please check again.'),
            'unconfirmed'  => Lang::t('key_confirm_missing', 'Not replaced: please confirm the unknown primary key first.'),
            'not_writable' => Lang::t('key_not_writable', 'The key file cannot be written.'),
        ];
        Request::flash($result === 'ok' ? 'ok' : 'error', $messages[$result]);
    }
    Request::redirect('status.php#sa-schluessel');
}

$platformSummary = Platform::summary();
$extensions = get_loaded_extensions();
sort($extensions);
$mailboxes = array_values(array_filter(Access::allMailboxes(), static fn (array $m): bool => (int) $m['enabled'] === 1));
$sources = SourceRegistry::all();
$manifest = SourceLoader::manifest();
$cleanupItems = CleanupChecklist::check(Config::appPath());
$cleanupRemaining = CleanupChecklist::remainingRequired($cleanupItems);

$saStatusFile = Config::storage('sa-rules/status.json');
$saStatus = is_file($saStatusFile) ? (json_decode((string) @file_get_contents($saStatusFile), true)['channels'] ?? []) : [];

$heartbeatFile = Config::storage('heartbeat.json');
$heartbeatAgo = Page::dateTime(@file_get_contents($heartbeatFile) !== false ? (int) ((json_decode((string) @file_get_contents($heartbeatFile), true)['timestamp'] ?? 0)) : 0);
$since30 = date('Y-m-d H:i:s', time() - 30 * 86400);

Page::render(Lang::t('status', 'Status'), Template::render('status', [
    'platformSummary'  => $platformSummary,
    'extensions'       => $extensions,
    'testResults'      => $testResults,
    'mailboxes'        => $mailboxes,
    'sources'          => $sources,
    'manifest'         => $manifest,
    'cleanupItems'     => $cleanupItems,
    'cleanupRemaining' => $cleanupRemaining,
    'saStatus'         => $saStatus,
    'keyCheck'         => RuleKey::lastCheck(),
    'heartbeatAgo'     => $heartbeatAgo,
    'since30'          => $since30,
]));
