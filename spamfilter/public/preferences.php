<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Config\Settings;
use App\Config\UserSettings;
use App\Security\Auth;
use App\Security\Csrf;
use App\Support\Lang;
use App\Support\MailHtml;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;

Page::requireLogin();
if (Auth::isAdmin()) {
    Request::redirect('settings.php'); // the admin maintains the defaults
}
$userId = (int) Auth::userId();

if (Request::isPost()) {
    if (!Csrf::checkRequest()) {
        Request::flash('error', Lang::t('x.the_form_has_expired_please_try_again', 'The form has expired. Please try again.'));
        Request::redirect('preferences.php');
    }

    if (Request::post('action', '') === 'reset') {
        foreach (UserSettings::KEYS as $key) {
            // Language and notification are chosen elsewhere.
            if ($key !== 'app_locale' && $key !== 'notify.new_device') {
                UserSettings::set($userId, $key, null);
            }
        }
        Request::flash('ok', Lang::t('pref.reset_done', 'The defaults apply again.'));
        Request::redirect('preferences.php');
    }

    // Select boxes: empty means default.
    $choices = [
        'sa.enabled'             => ['sa_enabled', ['0', '1']],
        'whitelist_require_auth' => ['whitelist_require_auth', ['0', '1']],
        'mailview.show_target'   => ['mailview_show_target', MailHtml::TARGET_MODES],
    ];
    foreach ($choices as $key => [$field, $allowed]) {
        $value = (string) Request::post($field, '');
        UserSettings::set($userId, $key, in_array($value, $allowed, true) ? $value : null);
    }

    $score = str_replace(',', '.', trim((string) Request::post('sa_required_score', '')));
    UserSettings::set($userId, 'sa.required_score', is_numeric($score) && (float) $score >= 1.0 && (float) $score <= 100.0 ? (string) (float) $score : null);

    // Lists: whatever equals the default is not stored and keeps following it.
    foreach (UserSettings::LISTS as $key) {
        $list = UserSettings::parseList((string) Request::post(str_replace('heuristic.', '', $key), ''));
        UserSettings::set($userId, $key, $list === Settings::getArray($key) ? null : (string) json_encode($list, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    }
    $categories = UserSettings::parseCategories((string) Request::post('phishing_categories', ''));
    UserSettings::set($userId, UserSettings::CATEGORIES, $categories === Settings::getArray(UserSettings::CATEGORIES)
        ? null : (string) json_encode((object) $categories, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));

    Request::flash('ok', Lang::t('x.settings_saved', 'Settings saved.'));
    Request::redirect('preferences.php');
}

Page::render(Lang::t('settings', 'Settings'), Template::render('preferences', ['own' => UserSettings::all($userId)]));
