<?php
/**
 * Processing log and system log.
 *
 * @var array $entries
 * @var array $lines
 * @var int $mailboxId
 * @var int $limit
 * @var string $channel
 * @var string $date
 * @var array<int,string> $dates
 * @var string $level
 * @var string $search
 * @var int $count
 * @var int $days
 * @var array $stats
 * @var bool $system admin: system log only; user: only their own mails
 */
use App\Support\Lang;
use App\Support\Page;
use App\Support\Template;
?>

<?php if (!$system): ?>
<h2><?= Lang::t('stats_title', 'Evaluation') ?></h2>
<div class="card">
    <p class="small">
        <?php foreach ([7, 30, 90] as $option): ?>
            <a class="button secondary" href="log.php?days=<?= $option ?>&amp;mailbox=<?= $mailboxId ?>"<?= $option === $days ? ' aria-current="true"' : '' ?>><?= sprintf(Lang::t('stats_days', '%d days'), $option) ?></a>
        <?php endforeach; ?>
    </p>
    <p>
        <?= sprintf(Lang::t('stats_summary', '%d mails checked, %d detected as spam.'), $stats['checked'], $stats['spam']) ?>
        <br><?= sprintf(Lang::t('stats_corrections', 'Corrections: %d wrongly detected (released), %d missed (marked as spam by hand).'), $stats['wrong_spam'], $stats['missed']) ?>
    </p>
    <?php foreach (['top' => Lang::t('stats_top', 'Most frequent signals in detected mails'), 'wrong' => Lang::t('stats_wrong', 'Signals involved in wrong detections')] as $list => $title): ?>
        <?php if ($stats[$list] !== []): ?>
            <h3><?= $title ?></h3>
            <ul>
                <?php foreach ($stats[$list] as $signal => $hits): ?>
                    <li class="small"><?= Template::e((string) $signal) ?>: <?= (int) $hits ?></li>
                <?php endforeach; ?>
            </ul>
        <?php endif; ?>
    <?php endforeach; ?>
</div>

<h2><?= Lang::t('log_processing_title', 'Processing log') ?></h2>
<div class="card">
    <table>
        <tr><th><?= Lang::t('log_col_time', 'Time') ?></th><th><?= Lang::t('log_col_sender', 'Sender') ?></th><th><?= Lang::t('log_col_subject', 'Subject') ?></th><th><?= Lang::t('log_col_score', 'Score') ?></th><th><?= Lang::t('log_col_action', 'Action') ?></th><th><?= Lang::t('log_col_reason', 'Reason') ?></th></tr>
        <?php if ($entries === []): ?>
            <tr><td colspan="6" class="small"><?= Lang::t('log_no_entries', 'No entries yet.') ?></td></tr>
        <?php else: ?>
            <?php foreach ($entries as $entry): ?>
                <?php
                $action = (string) $entry['action'];
                $badge = match ($action) {
                    'moved'   => Page::badge(Lang::t('log_status_moved', 'moved'), 'ok'),
                    'marked'  => Page::badge(Lang::t('log_status_marked', 'marked'), 'warn'),
                    'observed' => Page::badge(Lang::t('log_status_observed', 'would be spam'), 'warn'),
                    'kept'    => Page::badge(Lang::t('log_status_kept', 'kept'), 'muted'),
                    'skipped' => Page::badge(Lang::t('log_status_skipped', 'skipped'), 'muted'),
                    'deleted'  => Page::badge(Lang::t('log_status_deleted', 'deleted'), 'warn'),
                    'trial'    => Page::badge(Lang::t('log_status_trial', 'trial run'), 'warn'),
                    'released' => Page::badge(Lang::t('log_status_released', 'released'), 'ok'),
                    'manual'   => Page::badge(Lang::t('log_status_manual', 'manual'), 'muted'),
                    default    => Page::badge(Lang::t('error_state', 'Error'), 'error'),
                };
                ?>
                <tr>
                    <td><?= Page::dateTime($entry['created_at']) ?></td>
                    <td><?= Template::e((string) $entry['from_addr']) ?></td>
                    <td><?= Template::e((string) $entry['subject']) ?></td>
                    <td><?= number_format((float) $entry['score'], 3) ?></td>
                    <td><?= $badge ?></td>
                    <td class="small">
                        <?php $sorted = Page::sortReasons((string) ($entry['reason'] ?? '')); ?>
                        <?= Template::e(implode(', ', array_slice($sorted, 0, 2))) ?>
                        <?php if (count($sorted) > 2): ?>
                            <details class="more">
                                <summary><?= sprintf(Lang::t('more_reasons', '%d more'), count($sorted) - 2) ?></summary>
                                <?= Template::e(implode(', ', array_slice($sorted, 2))) ?>
                            </details>
                        <?php endif; ?>
                        <?php $why = json_decode((string) ($entry['detail'] ?? ''), true); ?>
                        <?php if (is_array($why) && isset($why['evidence'])): ?>
                            <details>
                                <summary><?= Lang::t('why', 'Why?') ?></summary>
                                <p><?= sprintf(Lang::t('why_total', 'Total %s, threshold %s'), number_format((float) $entry['score'], 3), number_format((float) ($why['threshold'] ?? 0.8), 2)) ?></p>
                                <ul>
                                    <?php foreach (['bayes' => 'Bayes', 'heuristic' => Lang::t('why_heuristic', 'Heuristics'), 'blacklist' => Lang::t('why_blacklist', 'Rules and blacklists'), 'dnsbl' => 'DNSBL', 'sa' => 'SpamAssassin', 'live' => 'urlscan.io'] as $method => $name): ?>
                                        <li><?= $name ?>: <?= number_format((float) ($why['evidence'][$method] ?? 0), 3) ?></li>
                                    <?php endforeach; ?>
                                </ul>
                                <?php if (($why['reasons'] ?? []) !== []): ?>
                                    <ul>
                                        <?php foreach ($why['reasons'] as $reason): ?>
                                            <li><?= Template::e((string) $reason['label']) ?> (+<?= (int) $reason['points'] ?>)</li>
                                        <?php endforeach; ?>
                                    </ul>
                                <?php endif; ?>
                                <?php if (($why['sa_rules'] ?? []) !== []): ?>
                                    <p class="mono" style="word-break:break-all"><?php foreach ($why['sa_rules'] as $rule => $points): ?><?= Template::e((string) $rule) ?> <?= number_format((float) $points, 1) ?><br><?php endforeach; ?></p>
                                <?php endif; ?>
                            </details>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
        <?php endif; ?>
    </table>
</div>

<?php else: ?>
<h2><?= Lang::t('log_system_title', 'System log') ?></h2>
<div class="card">
    <form method="get" action="log.php">
        <input type="hidden" name="mailbox" value="<?= $mailboxId ?>">
        <div class="form-grid">
            <div>
                <label><?= Lang::t('log_filter_channel', 'Channel') ?></label>
                <select name="channel">
                    <?php foreach (\App\Support\Logger::CHANNELS as $name): ?>
                        <option value="<?= $name ?>"<?= $name === $channel ? ' selected' : '' ?>><?= $name ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div>
                <label><?= Lang::t('log_filter_date', 'Day') ?></label>
                <select name="date">
                    <?php foreach (array_unique(array_merge([date('Y-m-d')], $dates)) as $day): ?>
                        <option value="<?= Template::e($day) ?>"<?= $day === $date ? ' selected' : '' ?>><?= Template::e($day) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div>
                <label><?= Lang::t('log_filter_level', 'Minimum level') ?></label>
                <select name="level">
                    <option value=""><?= Lang::t('log_filter_all', 'All') ?></option>
                    <?php foreach (['info' => 'Info', 'warning' => 'Warning', 'error' => 'Error'] as $value => $label): ?>
                        <option value="<?= $value ?>"<?= $value === $level ? ' selected' : '' ?>><?= $label ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div>
                <label><?= Lang::t('log_filter_search', 'Search (e.g. run or uid)') ?></label>
                <input type="text" name="q" value="<?= Template::e($search) ?>">
            </div>
            <div>
                <label><?= Lang::t('log_filter_lines', 'Lines') ?></label>
                <input type="number" name="lines" min="50" max="5000" value="<?= $count ?>">
            </div>
        </div>
        <p>
            <button type="submit"><?= Lang::t('log_filter_show', 'Show') ?></button>
            <button type="submit" class="secondary" name="download" value="1"><?= Lang::t('log_filter_download', 'Download this file') ?></button>
        </p>
    </form>
    <?php if ($lines === []): ?>
        <p class="small"><?= Lang::t('log_no_entries', 'No entries yet.') ?></p>
    <?php endif; ?>
    <pre class="log"><?= Template::e(implode("\n", $lines)) ?></pre>
</div>
<?php endif; ?>
