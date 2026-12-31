<?php

/**
 * Basic frame without navigation for neutral pages (e.g. sign-in – modernised UI).
 *
 * @var string $title
 * @var string $content
 * @var array  $flashes
 */
use App\Support\Lang;
use App\Support\Template;

$texts = [];
foreach (['passkey_insecure', 'passkey_request', 'passkey_create', 'passkey_aborted', 'passkey_failed', 'bad_response', 'rule_edit', 'rule_update', 'rule_new', 'rule_create'] as $key) {
    $texts[$key] = Lang::t('js_' . $key);
}
?>
<!doctype html>
<html lang="<?= Template::e(Lang::getLocale()) ?>">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="referrer" content="no-referrer">
<title><?= Template::e($title) ?> · Spamfilter</title>
<meta name="color-scheme" content="light dark">
<link rel="stylesheet" href="assets/style.css">
</head>
<body data-texts="<?= Template::e((string) json_encode($texts, JSON_UNESCAPED_UNICODE)) ?>">
<main>
  <div style="text-align: center; margin-bottom: 24px;">
    <svg width="48" height="48" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" style="margin: 0 auto;">
      <rect width="32" height="32" rx="8" fill="#2563eb"/>
      <path d="M16 6L24 9.5V16C24 21 20.5 25.2 16 26.5C11.5 25.2 8 21 8 16V9.5L16 6Z" fill="#ffffff" fill-opacity="0.15"/>
      <path d="M16 8.5L22 11.1V16C22 19.8 19.4 23.1 16 24.1C12.6 23.1 10 19.8 10 16V11.1L16 8.5Z" stroke="#ffffff" stroke-width="2" stroke-linejoin="round"/>
      <path d="M13 16L15 18L19 13" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
    <h2 style="margin: 8px 0 0; font-size: 22px;">Spamfilter</h2>
  </div>
  <?= Template::flashBlock($flashes) ?>
  <?= $content ?>
</main>
<footer class="footer"><?= Template::e(\App\Support\Version::copyright()) ?></footer>
<script src="assets/app.js" defer></script>
</body>
</html>
