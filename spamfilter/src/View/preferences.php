<?php
/**
 * A user's own settings.
 *
 * @var array<string,string> $own stored overrides
 */
use App\Config\Settings;
use App\Config\UserSettings;
use App\Security\Csrf;
use App\Support\Lang;
use App\Support\Page;
use App\Support\Template;

$badge = static fn (string $key): string => isset($own[$key])
    ? Page::badge(Lang::t('pref.own', 'own'), 'ok') : Page::badge(Lang::t('pref.default', 'default'), 'muted');
$select = static function (string $name, string $key, array $options, string $default) use ($own): string {
    $html = '<select name="' . $name . '"><option value="">' . Template::e(sprintf(Lang::t('pref.use_default', 'Default: %s'), $options[$default] ?? $default)) . '</option>';
    foreach ($options as $value => $label) {
        $html .= '<option value="' . Template::e((string) $value) . '"' . (($own[$key] ?? null) === (string) $value ? ' selected' : '') . '>' . Template::e($label) . '</option>';
    }

    return $html . '</select>';
};
$value = static fn (string $key): array => isset($own[$key]) ? (array) json_decode($own[$key], true) : Settings::getArray($key);
$onOff = ['1' => Lang::t('pref.on', 'on'), '0' => Lang::t('pref.off', 'off')];
$lists = [
    'keywords' => ['heuristic.keywords', Lang::t('keywords', 'Keywords (one per line, 2 points per hit, maximum 6)')],
    'shorteners' => ['heuristic.shorteners', Lang::t('shorteners', 'Short-URL services (one per line, 3 points)')],
    'suspicious_mailers' => ['heuristic.suspicious_mailers', Lang::t('suspicious_mailers', 'Suspicious mail programs (one per line, 3 points)')],
];
?>
<h2><?= Lang::t('pref.title', 'My settings') ?></h2>
<p class="small"><?= Lang::t('pref.intro', 'These settings apply to your mailboxes. Whatever you leave on default follows the settings of the administrator.') ?></p>
<form method="post" action="preferences.php">
    <?= Csrf::field() ?>
    <div class="card">
        <label><?= Lang::t('pref.sa', 'Check with SpamAssassin rules') ?> <?= $badge('sa.enabled') ?></label>
        <?= $select('sa_enabled', 'sa.enabled', $onOff, Settings::getInt('sa.enabled', 0) === 1 ? '1' : '0') ?>
        <p class="small"><?= Lang::t('pref.sa_mailbox', 'A choice made in the mailbox itself takes precedence.') ?></p>

        <label><?= Lang::t('sa_required_score', 'SpamAssassin: score that counts as spam') ?> <?= $badge('sa.required_score') ?></label>
        <input type="number" step="0.1" min="1" max="100" name="sa_required_score" value="<?= Template::e($own['sa.required_score'] ?? '') ?>" placeholder="<?= Template::e((string) Settings::getFloat('sa.required_score', 5.0)) ?>">

        <label><?= Lang::t('whitelist_require_auth', 'Apply whitelist only with matching SPF/DKIM') ?> <?= $badge('whitelist_require_auth') ?></label>
        <?= $select('whitelist_require_auth', 'whitelist_require_auth', $onOff, Settings::getBool('whitelist_require_auth') ? '1' : '0') ?>

        <label><?= Lang::t('mail.target_setting', 'Show link target behind links (formatted view)') ?> <?= $badge('mailview.show_target') ?></label>
        <?= $select('mailview_show_target', 'mailview.show_target', [
            'suspicious' => Lang::t('pref.target_suspicious', 'Suspicious links only'),
            'always' => Lang::t('mail.target_always', 'Always'),
            'never' => Lang::t('mail.target_never', 'Never (tooltip only)'),
        ], Settings::getString('mailview.show_target', 'suspicious')) ?>
    </div>

    <div class="card">
        <?php foreach ($lists as $name => [$key, $label]): ?>
            <label><?= $label ?> <?= $badge($key) ?></label>
            <textarea name="<?= $name ?>"><?= Template::e(implode("\n", $value($key))) ?></textarea>
        <?php endforeach; ?>
        <label><?= Lang::t('phishing_categories', 'Phishing categories (one per line: Category: Word1 | Word2)') ?> <?= $badge(UserSettings::CATEGORIES) ?></label>
        <textarea name="phishing_categories"><?= Template::e(UserSettings::formatCategories($value(UserSettings::CATEGORIES))) ?></textarea>
        <p><button type="submit"><?= Lang::t('save', 'Save') ?></button></p>
    </div>
</form>
<form method="post" action="preferences.php">
    <?= Csrf::field() ?>
    <input type="hidden" name="action" value="reset">
    <p><button type="submit" class="secondary"><?= Lang::t('pref.reset', 'Reset everything to default') ?></button></p>
</form>
