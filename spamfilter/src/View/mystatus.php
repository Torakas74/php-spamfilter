<?php
/**
 * Status for users: only their own things and what checks their own mails.
 *
 * @var int $lastRun
 * @var array<int,array<string,mixed>> $mailboxes
 * @var bool $urlscan
 * @var array<int,array{label:string,age:?int}> $lists
 * @var array $channels
 */
use App\Spam\BayesReadiness;
use App\Support\Lang;
use App\Support\MailboxErrors;
use App\Support\Page;
use App\Support\Template;
use App\Support\Version;

$modes = [
    'spam'       => Lang::t('mode_short_spam', 'Spam folder'),
    'quarantine' => Lang::t('mode_short_quarantine', 'Quarantine'),
    'mark'       => Lang::t('u.mode_mark', 'Mark in subject'),
    'observe'    => Lang::t('mode_short_observe', 'Observation'),
];
$filter = static fn (bool $on, string $label): string => Page::badge($label . ': ' . ($on ? Lang::t('u.on', 'on') : Lang::t('off', 'off')), $on ? 'ok' : 'muted') . ' ';
?>
<h2><?= Lang::t('u.filter_running', 'Is the filter running?') ?></h2>
<div class="card">
    <?php if ($lastRun > 0 && time() - $lastRun <= 1800): ?>
        <p><?= Page::badge(Lang::t('u.running', 'running'), 'ok') ?> <?= sprintf(Lang::t('last_run_ago', 'Last run %s'), Page::ago($lastRun)) ?></p>
    <?php else: ?>
        <p><?= Page::badge(Lang::t('filter_not_running', 'The filter is not running.'), 'error') ?> <?= Lang::t('u.tell_admin', 'Please let your administrator know.') ?></p>
    <?php endif; ?>
</div>

<h2><?= Lang::t('u.my_mailboxes', 'My mailboxes') ?></h2>
<?php if ($mailboxes === []): ?>
    <div class="card"><p><?= Lang::t('u.no_mailbox_yet', 'You have not added a mailbox yet.') ?></p></div>
<?php endif; ?>
<?php foreach ($mailboxes as $mailbox):
    $spam = (int) $mailbox['trained_spam'];
    $ham = (int) $mailbox['trained_ham'];
    $useBayes = (int) $mailbox['use_bayes'] === 1;
?>
<div class="card">
    <h3><?= Template::e($mailbox['name']) ?></h3>
    <p>
        <?php if ((int) $mailbox['enabled'] !== 1): ?>
            <?= Page::badge(Lang::t('u.disabled', 'disabled'), 'muted') ?>
        <?php elseif ($mailbox['last_run_status'] === 'error'): ?>
            <?= Page::badge(Lang::t('error_state', 'Error'), 'error') ?> <span class="small"><?= Template::e((string) $mailbox['last_error']) ?></span>
        <?php else: ?>
            <?= Page::badge(Lang::t('u.active', 'active'), 'ok') ?>
        <?php endif; ?>
        <span class="small">
            <?= Lang::t('u.last_fetch', 'Last fetch') ?>: <?= Page::dateTime($mailbox['last_run_at']) ?> ·
            <?= Lang::t('u.spam_goes', 'Spam handling') ?>: <?= Template::e($modes[(string) $mailbox['spam_mode']] ?? (string) $mailbox['spam_mode']) ?> ·
            <?= Lang::t('u.threshold', 'Threshold') ?>: <?= Template::e(number_format((float) $mailbox['threshold'], 2)) ?>
        </span>
    </p>
    <?php foreach (MailboxErrors::notices($mailbox) as $text): ?>
        <div class="alert error"><?= Template::e($text) ?></div>
    <?php endforeach; ?>
    <p>
        <?= $filter($mailbox['rule_count'] > 0, sprintf(Lang::t('u.rules_count', 'Rules (%d)'), $mailbox['rule_count'])) ?>
        <?= $filter($useBayes, 'Bayes') ?>
        <?= $filter((int) $mailbox['use_heuristics'] === 1, Lang::t('u.heuristics', 'Heuristics')) ?>
        <?= $filter($mailbox['uses_sa'], 'SpamAssassin') ?>
        <?= $filter((int) $mailbox['use_blacklists'] === 1, Lang::t('u.blacklists', 'Blacklists')) ?>
        <?= $filter($mailbox['uses_dnsbl'], 'DNSBL') ?>
        <?= $filter($urlscan, 'URLScan') ?>
        <?= $filter((int) $mailbox['auto_learn_spam'] === 1, Lang::t('u.auto_learn', 'Automatic learning')) ?>
    </p>
    <p class="small">
        <?= sprintf(Lang::t('u.learned', 'Learned: %d spam, %d ham.'), $spam, $ham) ?>
        <?php if ($useBayes): ?>
            <?= BayesReadiness::isReady($spam, $ham)
                ? Lang::t('u.bayes_counts', 'Bayes is taken into account.')
                : Lang::t('u.bayes_waits', 'Bayes does not count yet: at least 30 learned mails are needed, at least 10 of each.') ?>
        <?php endif; ?>
        <a href="train.php"><?= Lang::t('training') ?></a>
    </p>
</div>
<?php endforeach; ?>

<h2><?= Lang::t('u.up_to_date', 'How up to date is the filter?') ?></h2>
<div class="card">
    <table>
        <tr><th><?= Lang::t('source', 'Source') ?></th><th><?= Lang::t('u.as_of', 'Updated') ?></th></tr>
        <?php foreach ($lists as $list): ?>
            <tr><td><?= Template::e($list['label']) ?></td><td><?= $list['age'] === null ? '–' : Page::ago(time() - $list['age']) ?></td></tr>
        <?php endforeach; ?>
        <?php foreach ($channels as $channel): ?>
            <tr><td>SpamAssassin: <?= Template::e((string) ($channel['name'] ?? '?')) ?></td><td><?= Lang::t('u.version', 'Version') ?> <?= Template::e((string) ($channel['installedVersion'] ?? '–')) ?></td></tr>
        <?php endforeach; ?>
    </table>
</div>

<h2><?= Lang::t('u.program', 'Program') ?></h2>
<div class="card">
    <p><?= Lang::t('u.version', 'Version') ?> <strong><?= Version::NUMBER ?></strong> · <?= Template::e(Version::copyright()) ?></p>
</div>
