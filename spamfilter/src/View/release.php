<?php
/**
 * Release of a message.
 *
 * @var string $message
 * @var ?array $row
 * @var string $token
 * @var ?array $log
 */
use App\Support\Lang;
use App\Security\Csrf;
use App\Support\Template;
?>

<div class="card" style="max-width:640px;margin:40px auto">
    <h2><?= Lang::t('release_title', 'Release message') ?></h2>

    <?php if ($message !== ''): ?>
        <div class="alert ok"><?= Template::e($message) ?></div>
    <?php elseif ($row === null): ?>
        <div class="alert"><?= Lang::t('release_invalid_link', 'The link is invalid, expired or has already been used.') ?></div>
    <?php else: ?>
        <p><?= Lang::t('release_info', 'This message should be moved back to the inbox and learned as ham:') ?></p>
        <p><strong><?= Template::e((string) ($log['subject'] ?? Lang::t('release_unknown_subject', '(unknown subject)'))) ?></strong><br>
            <span class="small"><?= Lang::t('release_from', 'from') ?> <?= Template::e((string) ($log['from_addr'] ?? Lang::t('release_from_unknown', 'unknown'))) ?></span></p>

        <form method="post" action="release.php">
            <?= Csrf::field() ?>
            <input type="hidden" name="token" value="<?= Template::e($token) ?>">
            <button type="submit"><?= Lang::t('release_confirm', 'Yes, release') ?></button>
            <a class="button secondary" href="login.php"><?= Lang::t('release_cancel', 'Cancel') ?></a>
        </form>
        <p class="small"><?= sprintf(Lang::t('release_single_use', 'The link can be used once and expires on %s.'), Template::e((string) $row['expires_at'])) ?></p>
    <?php endif; ?>
</div>
