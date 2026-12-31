<?php

declare(strict_types=1);

namespace App\Support;

use App\Config\Config;

/**
 * Minimal templating. All output goes through e() (htmlspecialchars), so that
 * mail contents are never interpreted as HTML.
 */
final class Template
{
    public static function e(mixed $value): string
    {
        if ($value === null) {
            return '';
        }
        if (is_bool($value)) {
            return $value ? '1' : '0';
        }
        if (is_array($value)) {
            $value = implode(', ', array_map(static fn ($v) => is_scalar($v) ? (string) $v : get_debug_type($v), $value));
        }

        return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8');
    }

    /** @param array<string,mixed> $vars */
    public static function render(string $view, array $vars = []): string
    {
        $file = Config::appPath() . '/src/View/' . $view . '.php';
        if (!is_file($file)) {
            throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.template_not_found', 'Template not found: %s'), $view));
        }

        extract($vars, EXTR_SKIP);
        ob_start();
        require $file;

        return (string) ob_get_clean();
    }

    /** @param array<string,mixed> $vars */
    public static function layout(string $title, string $content, array $vars = []): string
    {
        return self::render('layout', array_merge($vars, [
            'title'   => $title,
            'content' => $content,
            'nav'     => self::nav(),
            'flashes' => Request::flashes(),
        ]));
    }

    /** @param array<string,mixed> $vars */
    public static function layoutNeutral(string $title, string $content, array $vars = []): string
    {
        return self::render('layoutNeutral', array_merge($vars, [
            'title'   => $title,
            'content' => $content,
            'nav'     => '',
            'flashes' => Request::flashes(),
        ]));
    }

    public static function nav(): string
    {
        // Every role only sees what it may actually call (checked on the page).
        $admin = \App\Security\Auth::isAdmin();
        $links = array_filter([
            'index.php'      => Lang::t('dashboard'),
            'messages.php'   => $admin ? null : Lang::t('nav_messages'),
            'mailboxes.php'  => $admin ? null : Lang::t('nav_mailboxes'),
            'train.php'      => $admin ? null : Lang::t('training'),
            'settings.php'   => $admin ? Lang::t('settings') : null,
            'preferences.php' => $admin ? null : Lang::t('settings'),
            'security.php'   => Lang::t('security'),
            'rules.php'      => Lang::t('rules'),
            'log.php'        => Lang::t('logs'),
            'status.php'     => $admin ? Lang::t('status') : null,
            'mystatus.php'   => $admin ? null : Lang::t('status'),
            'users.php'      => $admin ? Lang::t('u.users', 'Users') : null,
        ]);

        $current = basename((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
        $currentLocale = Lang::getLocale();

        $html = '<nav class="nav">';
        foreach ($links as $file => $label) {
            $active = ($current === $file) ? ' active' : '';
            $html .= '<a href="' . self::e($file) . '" class="' . trim($active) . '"' . ($active !== '' ? ' aria-current="page"' : '') . '>' . self::e($label) . '</a>';
        }

        $html .= '<form method="get" class="nav-lang">';
        $html .= '<select name="lang" id="lang-switcher" class="select-small">';
        foreach (Lang::getAvailableLanguages() as $code => $names) {
            $html .= '<option value="' . self::e($code) . '"' . ($currentLocale === $code ? ' selected' : '') . '>' . self::e($names['native_name']) . '</option>';
        }
        $html .= '</select>';
        $html .= '</form>';

        $html .= '<button type="button" id="theme-toggle" class="theme-toggle" aria-label="' . self::e(Lang::t('nav_theme')) . '">
            <span class="sun">☀</span>
            <span class="moon">☽</span>
        </button>';

        $html .= '<a href="logout.php" class="logout">' . self::e(Lang::t('logout')) . '</a>';
        $html .= '</nav>';

        return $html;
    }

    /** @param array<int,array{type:string,message:string}> $flashes */
    public static function flashBlock(array $flashes): string
    {
        if ($flashes === []) {
            return '';
        }

        $html = '<div class="flashes">';
        foreach ($flashes as $flash) {
            $type = in_array($flash['type'], ['ok', 'warn', 'error'], true) ? $flash['type'] : 'ok';
            $html .= '<div class="flash ' . self::e($type) . '">' . self::e($flash['message']) . '</div>';
        }
        $html .= '</div>';

        return $html;
    }
}
