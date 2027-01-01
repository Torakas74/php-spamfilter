<?php
/**
 * @var string $adminEmail
 * @var string $appBaseUrl
 * @var string $currentLogLevel
 * @var array $logLevels
 * @var array $categories
 * @var array $categoryLines
 * @var string $cronToken
 * @var string $cronBase
 * @var string $cronConfigKey
 */
use App\Support\Lang;
use App\Support\Template;
use App\Security\Csrf;
use App\Config\Settings;
use App\Cron\WebCron;
?>

<h2><?= Lang::t('two_factor_auth', 'Two-factor authentication') ?></h2>
<div class="card">
    <?php if (\App\Security\TwoFactor::isEnabled(\App\Security\Auth::userId())): ?>
        <p><?= \App\Support\Page::badge(Lang::t('two_factor_active', 'active'), 'ok') ?> <?= Lang::t('two_factor_active_info', 'Login requires an additional code from the authenticator app.') ?></p>
        <p class="small"><?= Lang::t('recovery_codes_remaining', 'Remaining recovery codes:') ?> <strong><?= \App\Security\TwoFactor::recoveryCodesRemaining(\App\Security\Auth::userId()) ?></strong></p>
    <?php else: ?>
        <p><?= \App\Support\Page::badge(Lang::t('two_factor_not_active', 'not active'), 'muted') ?> <?= Lang::t('two_factor_not_active_info', 'The second factor is currently not set up.') ?></p>
    <?php endif; ?>
</div>

<?php if (Settings::getString('admin.email', '') !== ''): ?>
<div class="card">
    <?php if (Settings::getString('admin.email_verified_at', '') !== ''): ?>
        <p><?= \App\Support\Page::badge(Lang::t('email_verified', 'confirmed'), 'ok') ?> <?= Lang::t('email_verified_info', 'The emergency address is confirmed.') ?></p>
    <?php else: ?>
        <p><?= \App\Support\Page::badge(Lang::t('email_unverified', 'not confirmed'), 'warn') ?> <?= Lang::t('email_unverified_info', 'Emergency access only works with a confirmed address.') ?></p>
        <form method="post" action="settings.php">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="email_send_code">
            <button type="submit" class="secondary"><?= Lang::t('email_send_code', 'Send confirmation code') ?></button>
        </form>
        <form method="post" action="settings.php">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="email_confirm">
            <label><?= Lang::t('email_code', 'Confirmation code') ?></label>
            <input type="text" name="email_code" inputmode="numeric" required>
            <p><button type="submit"><?= Lang::t('email_confirm', 'Confirm address') ?></button></p>
        </form>
    <?php endif; ?>
</div>
<?php endif; ?>

<h2><?= Lang::t('general_settings', 'General') ?></h2>
<div class="card">
    <form method="post" action="settings.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="save_general">
        <div class="form-grid">

        <div>
        <label><?= Lang::t('admin_email', 'Emergency address (email for emergency access)') ?></label>
        <input type="email" name="admin_email" value="<?= Template::e(Settings::getString('admin.email', '')) ?>">
        </div>

        <div>
        <label><?= Lang::t('emergency_mailbox', 'Also place the emergency link into this mailbox') ?></label>
        <p class="small"><?= Lang::t('emergency_mailbox_hint', 'Anyone who can read that mailbox and knows the password can then sign in without the second factor.') ?></p>
        <select name="emergency_mailbox">
            <option value="0"><?= Lang::t('none', 'none') ?></option>
            <?php $emergencyId = Settings::getInt(\App\Security\EmergencyMailbox::SETTING, 0);
            foreach (array_filter(\App\Security\Access::allMailboxes(), static fn (array $m): bool => (int) $m['enabled'] === 1 || (int) $m['id'] === $emergencyId) as $box): ?>
                <option value="<?= (int) $box['id'] ?>"<?= Settings::getInt(\App\Security\EmergencyMailbox::SETTING, 0) === (int) $box['id'] ? ' selected' : '' ?>><?= Template::e($box['name'] . ' (' . ($box['owner'] ?? '?') . ')') ?></option>
            <?php endforeach; ?>
        </select>
        <p class="small"><?= Lang::t('u.emergency_owner_reads', 'The owner of this mailbox can read the emergency link there. It is useless without the administrator password; still, only choose your own mailbox.') ?></p>
        </div>

        <div>
        <label><?= Lang::t('base_url', 'Base URL of the application (for release links)') ?></label>
        <input type="text" name="app_base_url" value="<?= Template::e(Settings::getString('app.base_url', '')) ?>" placeholder="https://example.org/spamfilter">
        </div>

        <div>
        <label><?= Lang::t('log_level', 'Log level') ?></label>
        <select name="log_level">
            <?php
            $logLevels = [
                'debug' => Lang::t('log_debug', 'Debug (very detailed)'),
                'info' => Lang::t('log_info', 'Info (default)'),
                'warning' => Lang::t('log_warning', 'Warning'),
                'error' => Lang::t('log_error', 'Error')
            ];
            $currentLogLevel = Settings::getString('log.level', 'info');
            foreach ($logLevels as $lvl => $lbl) {
                echo '<option value="' . $lvl . '"' . ($currentLogLevel === $lvl ? ' selected' : '') . '>' . $lbl . '</option>';
            }
            ?>
        </select>
        </div>

        <div>
        <label><?= Lang::t('mail.target_setting', 'Show link target behind links (formatted view)') ?></label>
        <select name="mailview_show_target">
            <?php
            $currentTarget = Settings::getString('mailview.show_target', 'suspicious');
            $targetModes = [
                'suspicious' => Lang::t('mail.target_suspicious', 'Only for suspicious links (recommended)'),
                'always' => Lang::t('mail.target_always', 'Always'),
                'never' => Lang::t('mail.target_never', 'Never (tooltip only)'),
            ];
            foreach ($targetModes as $value => $label) {
                echo '<option value="' . $value . '"' . ($currentTarget === $value ? ' selected' : '') . '>' . $label . '</option>';
            }
            ?>
        </select>
        </div>

        <div>
        <label><?= Lang::t('imap_driver', 'IMAP driver') ?></label>
        <p class="small"><?= Lang::t('imap_driver_active', 'Currently active:') ?> <strong><?= \App\Imap\ImapService::effectiveDriverName() === 'native' ? 'Native' : 'Pure PHP' ?></strong></p>
        <select name="imap_driver">
            <?php
            $currentDriver = Settings::getString('imap.driver', '');
            $nativeAvailable = \App\Imap\NativeDriver::isAvailable();
            $drivers = [
                '' => Lang::t('imap_driver_auto', 'Automatic (recommended)'),
                'native' => $nativeAvailable
                    ? Lang::t('imap_driver_native', 'Native (PHP IMAP extension)')
                    : Lang::t('imap_driver_native_missing', 'Native (PHP IMAP extension not available)'),
                'pure' => Lang::t('imap_driver_pure', 'Pure PHP (own IMAP client)'),
            ];
            foreach ($drivers as $value => $label) {
                echo '<option value="' . $value . '"' . ($currentDriver === $value ? ' selected' : '')
                    . ($value === 'native' && !$nativeAvailable ? ' disabled' : '') . '>' . Template::e($label) . '</option>';
            }
            ?>
        </select>
        </div>

        <label><input type="checkbox" name="sa_enabled" value="1"<?= Settings::getInt('sa.enabled', 0) === 1 ? ' checked' : '' ?>> <?= Lang::t('sa_enabled_default', 'Check with SpamAssassin rules (default for all mailboxes without their own choice)') ?></label>
        <label><input type="checkbox" name="whitelist_require_auth" value="1"<?= Settings::getBool('whitelist_require_auth') ? ' checked' : '' ?>> <?= Lang::t('whitelist_require_auth', 'Apply whitelist only with matching SPF/DKIM') ?></label>
        <label><input type="checkbox" name="use_dnsbl" value="1"<?= Settings::getBool('use_dnsbl', true) ? ' checked' : '' ?>> <?= Lang::t('use_dnsbl', 'Enable DNSBL queries') ?></label>
        <label><input type="checkbox" name="use_rdap" value="1"<?= Settings::getBool('use_rdap', false) ? ' checked' : '' ?>> <?= Lang::t('use_rdap', 'Check domain age via RDAP (transmits sender domain to registry)') ?></label>

        <div>
        <label><?= Lang::t('own_mail_header', 'Header name of the signature on own mails') ?></label>
        <input type="text" name="report_skip_header" value="<?= Template::e(\App\Support\OwnMail::headerName()) ?>">
        </div>

        <div>
        <label><?= Lang::t('points_dnsbl_ip', 'Points: DNSBL IP') ?></label>
        <input type="number" name="points_dnsbl_ip" value="<?= Settings::getInt('points.dnsbl_ip', 3) ?>">
        </div>

        <div>
        <label><?= Lang::t('points_dnsbl_domain', 'Points: DNSBL Domain') ?></label>
        <input type="number" name="points_dnsbl_domain" value="<?= Settings::getInt('points.dnsbl_domain', 3) ?>">
        </div>

        <div>
        <label><?= Lang::t('points_new_domain', 'Points: new domain') ?></label>
        <input type="number" name="points_new_domain" value="<?= Settings::getInt('points.new_domain', 4) ?>">
        </div>

        <div>
        <label><?= Lang::t('points_blacklist_max', 'Maximum points from all blacklists') ?></label>
        <input type="number" name="points_blacklist_max" value="<?= Settings::getInt('points.blacklist_max', 20) ?>">
        </div>

        <div>
        <label><?= Lang::t('points_single_source_max', 'Maximum points from a single blacklist source') ?></label>
        <input type="number" name="points_single_source_max" value="<?= Settings::getInt('points.single_source_max', 4) ?>">
        </div>

        <div>
        <label><?= Lang::t('max_mails_per_run', 'Maximum processed messages per run') ?></label>
        <input type="number" name="max_mails_per_run" value="<?= Settings::getInt('max_mails_per_run', 500) ?>">
        </div>

        <div>
        <label><?= Lang::t('mail_max_bytes', 'Maximum read bytes per message') ?></label>
        <input type="number" name="mail_max_bytes" value="<?= Settings::getInt('mail_max_bytes', 100000) ?>">
        </div>

        <div>
        <label><?= Lang::t('sa_required_score', 'SpamAssassin: score that counts as spam') ?></label>
        <input type="number" step="0.1" min="1" name="sa_required_score" value="<?= Template::e((string) Settings::getFloat('sa.required_score', 5.0)) ?>">
        </div>

        <div>
        <label><?= Lang::t('sa_authserv_id', 'Server ID of your provider in "Authentication-Results" (optional)') ?></label>
        <input type="text" name="sa_authserv_id" value="<?= Template::e(Settings::getString('sa.authserv_id', '')) ?>" placeholder="mx.example.org">
        </div>

        <div>
        <label><?= Lang::t('log_retention_days', 'Log retention in days (0 = unlimited)') ?></label>
        <input type="number" name="log_retention_days" value="<?= Settings::getInt('log_retention_days', 30) ?>">
        </div>
        </div>

        <p><button type="submit"><?= Lang::t('save', 'Save') ?></button></p>
    </form>
</div>

<h2><?= Lang::t('heuristics', 'Heuristics') ?></h2>
<div class="card">
    <form method="post" action="settings.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="save_heuristics">

        <label><?= Lang::t('keywords', 'Keywords (one per line, 2 points per hit, maximum 6)') ?></label>
        <textarea name="keywords"><?= Template::e(implode("\n", Settings::getArray('heuristic.keywords'))) ?></textarea>

        <label><?= Lang::t('shorteners', 'Short-URL services (one per line, 3 points)') ?></label>
        <textarea name="shorteners"><?= Template::e(implode("\n", Settings::getArray('heuristic.shorteners'))) ?></textarea>

        <label><?= Lang::t('suspicious_mailers', 'Suspicious mail programs (one per line, 3 points)') ?></label>
        <textarea name="suspicious_mailers"><?= Template::e(implode("\n", Settings::getArray('heuristic.suspicious_mailers'))) ?></textarea>

        <label><?= Lang::t('phishing_categories', 'Phishing categories (one per line: Category: Word1 | Word2)') ?></label>
        <textarea name="phishing_categories"><?php
            $categories = Settings::getArray('heuristic.phishing_categories');
            $categoryLines = [];
            foreach ($categories as $category => $words) {
                if (is_array($words)) {
                    $categoryLines[] = $category . ': ' . implode(' | ', $words);
                }
            }
            echo Template::e(implode("\n", $categoryLines));
        ?></textarea>

        <p><button type="submit"><?= Lang::t('save', 'Save') ?></button></p>
    </form>
</div>

<h2><?= Lang::t('smtp_settings_global', 'SMTP settings (global)') ?></h2>
<div class="card">
    <form method="post" action="settings.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="save_smtp">

        <label><?= Lang::t('smtp_server', 'Server') ?></label>
        <input type="text" name="smtp_global_host" value="<?= Template::e(Settings::getString('smtp.global.host', '')) ?>">

        <label><?= Lang::t('smtp_port', 'Port') ?></label>
        <input type="number" name="smtp_global_port" value="<?= Settings::getInt('smtp.global.port', 465) ?>">

        <label><?= Lang::t('smtp_username', 'Username') ?></label>
        <input type="text" name="smtp_global_username" value="<?= Template::e(Settings::getString('smtp.global.username', '')) ?>">

        <label><?= Lang::t('password', 'Password') ?><?= Lang::t('smtp_password_if_changed', ' (only if changed)') ?></label>
        <input type="password" name="smtp_global_password" autocomplete="new-password">

        <label><?= Lang::t('smtp_encryption', 'Encryption') ?></label>
        <select name="smtp_global_encryption">
            <?php foreach (['ssl' => 'SSL/TLS (465)', 'tls' => 'STARTTLS', 'none' => Lang::t('none', 'none')] as $value => $label): ?>
                <option value="<?= $value ?>"<?= Settings::getString('smtp.global.encryption', 'ssl') === $value ? ' selected' : '' ?>><?= $label ?></option>
            <?php endforeach; ?>
        </select>

        <label><?= Lang::t('smtp_from', 'Sender address') ?></label>
        <input type="text" name="smtp_global_from" value="<?= Template::e(Settings::getString('smtp.global.from_addr', '')) ?>">

        <p><button type="submit"><?= Lang::t('save', 'Save') ?></button></p>
    </form>
</div>

<h2><?= Lang::t('external_sources', 'External data sources') ?></h2>
<div class="card">
    <form method="post" action="settings.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="save_sources">
        <table>
            <tr><th><?= Lang::t('source', 'Source') ?></th><th><?= Lang::t('source_active', 'Active') ?></th><th><?= Lang::t('source_points', 'Points') ?></th><th><?= Lang::t('source_note', 'Note') ?></th></tr>
            <?php foreach (\App\Blacklist\SourceRegistry::all() as $name => $source):
                $enabled = Settings::getString('sources.' . $name . '.enabled', '') === '' ? (bool) $source['enabled'] : Settings::getBool('sources.' . $name . '.enabled');
            ?>
                <tr>
                    <td><?= Template::e($source['label']) ?><br><span class="small mono"><?= Template::e($source['url']) ?></span></td>
                    <td><input type="checkbox" name="source_<?= Template::e($name) ?>" value="1"<?= $enabled ? ' checked' : '' ?>></td>
                    <td><input type="number" name="points_<?= Template::e($name) ?>" value="<?= Settings::getInt('sources.' . $name . '.points', (int) $source['points']) ?>" style="max-width:80px"></td>
                    <td class="small"><?= Template::e($source['license']) ?></td>
                </tr>
            <?php endforeach; ?>
        </table>
        <div style="margin-top:15px">
            <label><?= Lang::t('auth_key_urlhaus', 'Auth Key: abuse.ch (URLhaus)') ?></label>
            <input type="text" name="key_urlhaus" value="<?= Template::e(Settings::getString('sources.urlhaus.key', '')) ?>">
        </div>
        <div style="margin-top:10px">
            <label><?= Lang::t('api_key_urlscan', 'API Key: urlscan.io') ?></label>
            <input type="text" name="key_urlscan" value="<?= Template::e(Settings::getString('sources.urlscan.key', '')) ?>">
        </div>
        <p><button type="submit"><?= Lang::t('save', 'Save') ?></button></p>
    </form>
</div>

<?php
$cronToken = WebCron::token();
$cronBase = WebCron::publicBaseUrl();
$cronConfigKey = WebCron::configKey();
?>
<h2><?= Lang::t('schedule_title', 'Schedule') ?></h2>
<div class="card">
    <p class="small"><?= Lang::t('schedule_hint', 'The main run also performs these tasks when they are due, at most one per call. The daily report uses the hour set for each mailbox.') ?></p>
    <form method="post" action="settings.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="save_schedule">
        <label><?= Lang::t('cron.time_budget', 'Time budget per run in seconds (0 = unlimited)') ?></label>
        <input type="number" name="cron_time_budget" min="0" max="3600" value="<?= (int) Settings::getFloat('cron.time_budget', \App\Cron\JobRunner::DEFAULT_TIME_BUDGET) ?>">
        <p class="small"><?= Lang::t('cron.time_budget_info', 'The mailboxes waiting longest come first. What does not fit follows in the next run.') ?></p>
        <label><input type="checkbox" name="schedule_auto" value="1"<?= \App\Cron\Scheduler::enabled() ? ' checked' : '' ?>> <?= Lang::t('schedule_auto', 'Run due tasks with the main run') ?></label>
        <div class="form-grid">
            <?php foreach (\App\Cron\Scheduler::JOBS as $job):
                $last = WebCron::age($job); ?>
            <div>
                <label><?= Template::e(match ($job) {
                    'update-lists' => Lang::t('job_blacklist', 'Update blacklists'),
                    'update-rules' => Lang::t('job_rules', 'Update SpamAssassin rules'),
                    default => Lang::t('job_maintenance', 'Maintenance & cleanup'),
                }) ?> – <?= Lang::t('schedule_from_hour', 'from hour (0–23)') ?></label>
                <input type="number" min="0" max="23" name="hour_<?= str_replace('-', '_', $job) ?>" value="<?= \App\Cron\Scheduler::hour($job) ?>">
                <p class="small"><?= Lang::t('schedule_last_run', 'Last run:') ?> <?= $last === null ? Lang::t('schedule_never', 'never') : Template::e(\App\Support\Page::ago(date('Y-m-d H:i:s', time() - $last))) ?></p>
            </div>
            <?php endforeach; ?>
            <div>
                <label><?= Lang::t('schedule_weekday', 'Maintenance on') ?></label>
                <select name="maintenance_weekday">
                    <?php foreach ([1 => Lang::t('weekday_1', 'Monday'), 2 => Lang::t('weekday_2', 'Tuesday'), 3 => Lang::t('weekday_3', 'Wednesday'), 4 => Lang::t('weekday_4', 'Thursday'), 5 => Lang::t('weekday_5', 'Friday'), 6 => Lang::t('weekday_6', 'Saturday'), 0 => Lang::t('weekday_0', 'Sunday')] as $day => $name): ?>
                        <option value="<?= $day ?>"<?= \App\Cron\Scheduler::weekday() === $day ? ' selected' : '' ?>><?= $name ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
        </div>
        <p><button type="submit"><?= Lang::t('save', 'Save') ?></button></p>
    </form>
</div>

<h2 id="cronjobs"><?= Lang::t('cron_web', 'Cron jobs via the web (HTTP)') ?></h2>
<div class="card">
    <p class="small"><?= Lang::t('cron_http_hint', 'For web hosts where cronjobs can only be called as a <strong>URL</strong>.') ?></p>
    <label><?= Lang::t('cron_token', 'Cronjob token (visible here only)') ?></label>
    <p class="mono" style="word-break:break-all;background:var(--subtle);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px 10px"><?= Template::e($cronToken) ?></p>
    <form method="post" action="settings.php" class="inline" data-confirm="<?= Lang::t('regenerate_confirm', 'Regenerate token? The old token becomes invalid immediately and the cronjobs at your web host must be adjusted.') ?>">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="cron_regenerate">
        <button type="submit" class="secondary"><?= Lang::t('regenerate_token', 'Regenerate token') ?></button>
    </form>
    <?php if ($cronConfigKey !== ''): ?>
        <p class="small" style="margin-top:10px"><?= Lang::t('local_config_hint', 'Additionally, a separate key is stored in config/local.php.') ?></p>
    <?php endif; ?>
    <p style="margin-top:14px"><strong><?= Lang::t('schedule_one_cron', 'One cron job is enough: call the main run every 15 minutes.') ?></strong></p>
    <p class="small mono" style="word-break:break-all"><?= Template::e(WebCron::cronLine(WebCron::jobUrl($cronBase, 'cron'), $cronToken)) ?></p>
    <details>
        <summary><?= Lang::t('schedule_single_jobs', 'Addresses of the individual jobs (optional)') ?></summary>
    <table style="margin-top:14px">
        <tr><th><?= Lang::t('cron_job', 'Job') ?></th><th><?= Lang::t('cron_schedule', 'Schedule') ?></th><th><?= Lang::t('cron_address', 'Address') ?></th><th><?= Lang::t('cron_command', 'Command') ?></th></tr>
        <?php foreach (WebCron::JOBS as $job => $label):
            $label = \App\Support\Lang::t('job.' . $job, $label);
            $url = WebCron::jobUrl($cronBase, $job);
            $urlWithToken = $url . '&token=' . rawurlencode($cronToken);
            $jobLabel = match($job) {
                'cron' => Lang::t('job_main', 'Main run (spam check & mail fetch)'),
                'update-lists' => Lang::t('job_blacklist', 'Update blacklists'),
                'update-rules' => Lang::t('job_rules', 'Update SpamAssassin rules'),
                'daily-report' => Lang::t('job_report', 'Send daily report'),
                'maintenance' => Lang::t('job_maintenance', 'Maintenance & cleanup'),
                default => $label
            };
        ?>
            <tr>
                <td><strong><?= Template::e($job) ?></strong><br><span class="small"><?= Template::e($jobLabel) ?></span></td>
                <td class="small"><?= Template::e(WebCron::schedule($job)) ?></td>
                <td class="small mono" style="word-break:break-all"><a href="<?= Template::e($urlWithToken) ?>" target="_blank" rel="noopener noreferrer"><?= Template::e($urlWithToken) ?></a></td>
                <td class="small mono" style="word-break:break-all"><?= Template::e(WebCron::cronLine($url, $cronToken)) ?></td>
            </tr>
        <?php endforeach; ?>
    </table>
    </details>
</div>
