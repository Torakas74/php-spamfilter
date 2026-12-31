<?php
/**
 * @var ?array $heartbeat
 * @var array $stats
 * @var array $mailboxes
 */
use App\Support\Lang;
use App\Support\Page;
use App\Support\Template;
use App\Security\Csrf;
?>

<?php if ($heartbeat !== null): ?>
    <?php $age = time() - (int) ($heartbeat['timestamp'] ?? 0); ?>
    <?php if ($age > 1800): ?>
        <div class="alert">
            <strong><?= Lang::t('filter_not_running', 'The filter is not running.') ?></strong> <?= sprintf(Lang::t('last_run_ago', 'Last run %s'), Page::ago((int) ($heartbeat['timestamp'] ?? 0))) ?>
            <?= \App\Security\Auth::isAdmin()
                ? Lang::t('check_cron_config', 'Please check the cronjob configuration. More details in the <a href="settings.php#cronjobs">settings</a>.')
                : Lang::t('u.tell_admin', 'Please let your administrator know.') ?>
        </div>
    <?php endif; ?>
<?php else: ?>
    <div class="alert warn">
        <strong><?= Lang::t('no_cron_logged', 'No cronjob run logged yet.') ?></strong> <?= \App\Security\Auth::isAdmin()
            ? Lang::t('setup_cron_info', 'Please set up the cronjob (every 15 minutes) – via CLI or the web address in the <a href="settings.php#cronjobs">settings</a>.')
            : Lang::t('u.tell_admin', 'Please let your administrator know.') ?>
    </div>
<?php endif; ?>

<div class="grid stats">
    <div class="card"><div class="kv"><?= Lang::t('moved_7_days', 'Moved (7 days)') ?></div><div style="font-size:26px; font-weight:700; margin-top:4px;"><?= $stats['moved7'] ?></div></div>
    <div class="card"><div class="kv"><?= Lang::t('moved_30_days', 'Moved (30 days)') ?></div><div style="font-size:26px; font-weight:700; margin-top:4px;"><?= $stats['moved30'] ?></div></div>
    <div class="card"><div class="kv"><?= Lang::t('marked_30_days', 'Marked in subject (30 days)') ?></div><div style="font-size:26px; font-weight:700; margin-top:4px;"><?= $stats['marked30'] ?></div></div>
    <div class="card"><div class="kv"><?= Lang::t('kept_30_days', 'Kept (30 days)') ?></div><div style="font-size:26px; font-weight:700; margin-top:4px;"><?= $stats['kept30'] ?></div></div>
    <div class="card"><div class="kv"><?= Lang::t('hits_30_days', 'URLScan hits (30 days)') ?></div><div style="font-size:26px; font-weight:700; margin-top:4px;"><?= $stats['liveHits30'] ?></div></div>
    <div class="card"><div class="kv"><?= Lang::t('errors_30_days', 'Errors (30 days)') ?></div><div style="font-size:26px; font-weight:700; margin-top:4px; color:var(--err);"><?= $stats['errors'] ?></div></div>
</div>

<?php if (!\App\Security\Auth::isAdmin()): ?>
<h2><?= Lang::t('mailboxes_title', 'Mailboxes') ?></h2>
<div class="card">
<?php if ($mailboxes === []): ?>
    <p><?= Lang::t('no_active_mailboxes', 'There is no active mailbox. Please create or enable one in <a href="mailboxes.php">Mailbox management</a>.') ?></p>
<?php else: ?>
    <table>
        <tr>
            <th><?= Lang::t('name', 'Name') ?></th>
            <th><?= Lang::t('imap_host_user', 'IMAP host / user') ?></th>
            <th><?= Lang::t('mode', 'Mode') ?></th>
            <th><?= Lang::t('threshold_label', 'Threshold') ?></th>
            <th><?= Lang::t('last_run_label', 'Last run') ?></th>
            <th><?= Lang::t('status_label', 'Status') ?></th>
            <th><?= Lang::t('action_label', 'Action') ?></th>
        </tr>
        <?php foreach ($mailboxes as $mailbox):
            $mailboxId = (int) $mailbox['id'];
            $lastRun = $mailbox['last_run_at'];
            $lastRunStatus = $mailbox['last_run_status'];
            $enabled = (int) ($mailbox['enabled'] ?? 1) === 1;
        ?>
            <tr>
                <td><strong><?= Template::e($mailbox['name']) ?></strong></td>
                <td class="small"><?= Template::e($mailbox['imap_host']) ?><br><?= Template::e($mailbox['imap_username']) ?></td>
                <td><?= Template::e(match ((string) $mailbox['spam_mode']) {
                    'quarantine' => Lang::t('mode_short_quarantine', 'Quarantine'),
                    'mark'       => Lang::t('mode_short_mark', 'Learning mode'),
                    'observe'    => Lang::t('mode_short_observe', 'Observation'),
                    default      => Lang::t('mode_short_spam', 'Spam folder'),
                }) ?></td>
                <td><?= number_format((float) $mailbox['threshold'], 3) ?></td>
                <td class="small">
                    <?= Page::dateTime($lastRun) ?><br>
                    <span class="small"><?= Page::ago($lastRun) ?></span>
                </td>
                <td>
                    <?php if (!$enabled): ?>
                        <?= Page::badge(Lang::t('badge_deactivated', 'deactivated'), 'muted') ?>
                    <?php elseif ($lastRunStatus === 'ok'): ?>
                        <?= Page::badge(Lang::t('badge_ok', 'OK'), 'ok') ?>
                    <?php elseif ($lastRunStatus === 'error'): ?>
                        <?= Page::badge(Lang::t('badge_error', 'Error'), 'error') ?>
                    <?php else: ?>
                        <?= Page::badge(Lang::t('badge_new_pending', 'new / pending'), 'muted') ?>
                    <?php endif; ?>
                </td>
                <td>
                    <form method="post" action="index.php" style="margin:0">
                        <?= Csrf::field() ?>
                        <input type="hidden" name="action" value="run">
                        <input type="hidden" name="mailbox_id" value="<?= $mailboxId ?>">
                        <button type="submit" class="secondary" style="padding:4px 10px; font-size:13px;"><?= Lang::t('action_check_now', 'Check now') ?></button>
                    </form>
                </td>
            </tr>
        <?php endforeach; ?>
    </table>
<?php endif; ?>
</div>
<?php endif; ?>
