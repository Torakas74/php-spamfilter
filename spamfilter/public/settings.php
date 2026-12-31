<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Config\Config;
use App\Config\Settings;
use App\Config\UserSettings;
use App\Cron\WebCron;
use App\Security\Csrf;
use App\Support\Audit;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;

Page::requireAdmin();

if (Request::isPost()) {
    if (!Csrf::checkRequest()) {
        Request::flash('error', \App\Support\Lang::t('x.the_form_has_expired_please_try_again', 'The form has expired. Please try again.'));
        Request::redirect('settings.php');
    }

    $action = (string) Request::post('action', '');

    if ($action === 'save_general') {
        $email = trim((string) Request::post('admin_email', ''));
        if ($email !== Settings::getString('admin.email', '')) {
            Settings::set('admin.email', $email);
            \App\Config\Database::execute('UPDATE `users` SET `email` = ? WHERE `role` = ?', [$email, 'admin']);
            Settings::set('admin.email_verified_at', ''); // new address: confirm again
        }
        Settings::set(\App\Security\EmergencyMailbox::SETTING, (string) max(0, Request::postInt('emergency_mailbox', 0)));
        Settings::set('app.base_url', rtrim(trim((string) Request::post('app_base_url', '')), '/'));
        $driver = (string) Request::post('imap_driver', '');
        Settings::set('imap.driver', in_array($driver, ['native', 'pure'], true) ? $driver : '');
        $showTarget = (string) Request::post('mailview_show_target', '');
        Settings::set('mailview.show_target', in_array($showTarget, \App\Support\MailHtml::TARGET_MODES, true) ? $showTarget : 'suspicious');
        Settings::set('log.level', trim((string) Request::post('log_level', 'info')));
        Settings::set('sa.enabled', Request::postBool('sa_enabled') ? '1' : '0');
        Settings::set('whitelist_require_auth', Request::postBool('whitelist_require_auth') ? '1' : '0');
        Settings::set('use_dnsbl', Request::postBool('use_dnsbl') ? '1' : '0');
        Settings::set('use_rdap', Request::postBool('use_rdap') ? '1' : '0');
        Settings::set('report.skip_header', trim((string) Request::post('report_skip_header', '')));
        Settings::set('points.dnsbl_ip', (string) Request::postInt('points_dnsbl_ip', 3));
        Settings::set('points.dnsbl_domain', (string) Request::postInt('points_dnsbl_domain', 3));
        Settings::set('points.new_domain', (string) Request::postInt('points_new_domain', 4));
        Settings::set('points.blacklist_max', (string) Request::postInt('points_blacklist_max', 20));
        Settings::set('points.single_source_max', (string) Request::postInt('points_single_source_max', 4));
        Settings::set('max_mails_per_run', (string) Request::postInt('max_mails_per_run', 500));
        Settings::set('mail_max_bytes', (string) Request::postInt('mail_max_bytes', 100000));
        Settings::set('rdap.new_domain_days', (string) Request::postInt('rdap_new_domain_days', 30));
        $required = (float) str_replace(',', '.', (string) Request::post('sa_required_score', '5'));
        Settings::set('sa.required_score', (string) ($required >= 1.0 && $required <= 100.0 ? $required : 5.0));
        Settings::set('sa.authserv_id', strtolower(trim((string) Request::post('sa_authserv_id', ''))));
        Settings::set('log_retention_days', (string) Request::postInt('log_retention_days', 30));
        Request::flash('ok', \App\Support\Lang::t('x.settings_saved', 'Settings saved.'));
    }

    if ($action === 'save_schedule') {
        $budget = Request::postInt('cron_time_budget', 240);
        Settings::set('cron.time_budget', (string) ($budget <= 0 ? 0 : max(30, min(3600, $budget))));
        Settings::set('schedule.auto', Request::postBool('schedule_auto') ? '1' : '0');
        foreach (\App\Cron\Scheduler::JOBS as $job) {
            $field = 'hour_' . str_replace('-', '_', $job);
            Settings::set('schedule.' . $job . '.hour', (string) max(0, min(23, Request::postInt($field, \App\Cron\Scheduler::hour($job)))));
        }
        Settings::set('schedule.maintenance.weekday', (string) max(0, min(6, Request::postInt('maintenance_weekday', 0))));
        Request::flash('ok', \App\Support\Lang::t('x.settings_saved', 'Settings saved.'));
        Request::redirect('settings.php#cronjobs');
    }

    if ($action === 'email_send_code') {
        $address = Settings::getString('admin.email', '');
        $code = (string) random_int(10000000, 99999999);
        $sent = $address !== '' && \App\Support\Mailer::send(
            $address,
            \App\Support\Lang::t('x.spam_filter_confirmation_code_for_the_emerge', 'Spam filter: confirmation code for the emergency address'),
            '',
            sprintf(\App\Support\Lang::t('x.confirmation_code', 'Confirmation code: %s (valid for 30 minutes)'), $code),
            \App\Report\DailyReport::smtpConfig([])
        );
        if ($sent) {
            $_SESSION['_email_code'] = ['hash' => hash('sha256', $code), 'address' => $address, 'expires' => time() + 1800, 'tries' => 0];
            Request::flash('ok', \App\Support\Lang::t('x.the_confirmation_code_has_been_sent', 'The confirmation code has been sent.'));
        } else {
            Request::flash('error', \App\Support\Lang::t('x.sending_failed_please_check_the_address_and', 'Sending failed. Please check the address and SMTP settings.'));
        }
    }

    if ($action === 'email_confirm') {
        $pending = $_SESSION['_email_code'] ?? null;
        if (is_array($pending) && $pending['tries'] < 5 && $pending['expires'] >= time()
            && $pending['address'] === Settings::getString('admin.email', '')
            && hash_equals($pending['hash'], hash('sha256', trim((string) Request::post('email_code', ''))))) {
            Settings::set('admin.email_verified_at', date('Y-m-d H:i:s'));
            unset($_SESSION['_email_code']);
            Audit::log('admin.email_verified', 'settings', 'admin.email');
            Request::flash('ok', \App\Support\Lang::t('x.the_emergency_address_is_confirmed', 'The emergency address is confirmed.'));
        } else {
            if (is_array($pending)) {
                $_SESSION['_email_code']['tries']++;
            }
            Request::flash('error', \App\Support\Lang::t('x.the_code_is_wrong_or_has_expired', 'The code is wrong or has expired.'));
        }
    }

    if ($action === 'save_heuristics') {
        $keywords = UserSettings::parseList((string) Request::post('keywords', ''));
        $shorteners = UserSettings::parseList((string) Request::post('shorteners', ''));
        $mailers = UserSettings::parseList((string) Request::post('suspicious_mailers', ''));
        $categories = UserSettings::parseCategories((string) Request::post('phishing_categories', ''));

        Settings::setArray('heuristic.keywords', $keywords);
        Settings::setArray('heuristic.shorteners', $shorteners);
        Settings::setArray('heuristic.suspicious_mailers', $mailers);
        Settings::setArray('heuristic.phishing_categories', $categories);
        Request::flash('ok', \App\Support\Lang::t('x.heuristic_settings_saved', 'Heuristic settings saved.'));
    }

    if ($action === 'save_smtp') {
        $password = (string) Request::post('smtp_global_password', '');
        Settings::set('smtp.global.host', trim((string) Request::post('smtp_global_host', '')));
        Settings::set('smtp.global.port', (string) Request::postInt('smtp_global_port', 465));
        Settings::set('smtp.global.username', trim((string) Request::post('smtp_global_username', '')));
        Settings::set('smtp.global.encryption', (string) Request::post('smtp_global_encryption', 'ssl'));
        Settings::set('smtp.global.from_addr', trim((string) Request::post('smtp_global_from', '')));
        if ($password !== '') {
            Settings::set('smtp.global.password_enc', \App\Security\Crypto::encrypt($password, 'smtp:global'));
        }
        Request::flash('ok', \App\Support\Lang::t('x.smtp_defaults_saved', 'SMTP defaults saved.'));
    }

    if ($action === 'save_sources') {
        foreach (\App\Blacklist\SourceRegistry::all() as $name => $source) {
            Settings::set('sources.' . $name . '.enabled', Request::postBool('source_' . $name) ? '1' : '0');
            Settings::set('sources.' . $name . '.points', (string) Request::postInt('points_' . $name, (int) $source['points']));
        }
        Settings::set('sources.urlhaus.key', trim((string) Request::post('key_urlhaus', '')));
        Settings::set('sources.urlscan.key', trim((string) Request::post('key_urlscan', '')));
        Request::flash('ok', \App\Support\Lang::t('x.source_settings_saved', 'Source settings saved.'));
    }

    if ($action === 'cron_regenerate') {
        WebCron::regenerate();
        Audit::log('cron.token.regenerate', 'settings', WebCron::TOKEN_KEY);
        Request::flash('ok', \App\Support\Lang::t('x.new_cron_key_generated_the_old_key_is_invali', 'New cron key generated. The old key is invalid from now on – please update the cron jobs at your web host.'));
        Request::redirect('settings.php#cronjobs');
    }

    Request::redirect('settings.php');
}

Page::render(\App\Support\Lang::t('x.settings', 'Settings'), Template::render('settings'));
