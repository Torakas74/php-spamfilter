<?php
/**
 * Training: mark recent mails from inbox and spam folder as spam/ham.
 *
 * @var array $mailboxes
 * @var array $mailbox
 * @var int $mailboxId
 * @var array $sections
 */
use App\Support\Lang;
use App\Support\Page;
use App\Support\Template;
use App\Security\Csrf;
?>

<div class="card">
    <form method="get" action="train.php">
        <label><?= Lang::t('train_mailbox_label', 'Mailbox') ?></label>
        <select name="mailbox" data-autosubmit>
            <?php foreach ($mailboxes as $entry): ?>
                <option value="<?= (int) $entry['id'] ?>"<?= (int) $entry['id'] === $mailboxId ? ' selected' : '' ?>><?= Template::e((string) $entry['name']) ?></option>
            <?php endforeach; ?>
        </select>
        <button type="submit" class="secondary"><?= Lang::t('switch', 'Switch') ?></button>
    </form>
    <p class="small"><?= sprintf(Lang::t('training_stats_info'), (int) $mailbox['trained_spam'], (int) $mailbox['trained_ham'], 30) ?></p>
</div>

<?php foreach ($sections as $section): ?>
    <h2><?= Template::e($section['label']) ?> (<?= Template::e($section['folder']) ?>)</h2>
    <div class="card">
        <?php if ($section['error'] !== ''): ?>
            <p class="small"><?= sprintf(Lang::t('train_folder_unreachable'), Template::e($section['error'])) ?></p>
        <?php elseif ($section['rows'] === []): ?>
            <p class="small"><?= Lang::t('train_no_messages') ?></p>
        <?php else: ?>
            <table>
                <tr><th><?= Lang::t('train_col_subject') ?></th><th><?= Lang::t('train_col_sender') ?></th><th><?= Lang::t('train_col_date') ?></th><th><?= Lang::t('train_col_learn') ?></th></tr>
                <?php foreach ($section['rows'] as $entry): ?>
                    <?php
                    $uid = (int) $entry['uid'];
                    $header = $entry['header'];
                    ?>
                    <tr>
                        <td><?= Template::e((string) ($header['subject'] ?? Lang::t('train_no_subject'))) ?></td>
                        <td><?= Template::e((string) ($header['from_addr'] ?? '')) ?></td>
                        <td><?= Page::dateTime($header['sent_at'] ?? null) ?></td>
                        <td>
                            <form method="post" class="inline"><?= Csrf::field() ?>
                                <input type="hidden" name="action" value="mark_spam">
                                <input type="hidden" name="uid" value="<?= $uid ?>">
                                <input type="hidden" name="from_folder" value="<?= Template::e($section['folder']) ?>">
                                <button type="submit"><?= Lang::t('train_mark_spam', 'As spam') ?></button>
                            </form>
                            <form method="post" class="inline"><?= Csrf::field() ?>
                                <input type="hidden" name="action" value="mark_ham">
                                <input type="hidden" name="uid" value="<?= $uid ?>">
                                <input type="hidden" name="from_folder" value="<?= Template::e($section['folder']) ?>">
                                <button type="submit" class="secondary"><?= Lang::t('train_mark_ham', 'As ham') ?></button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
            </table>
        <?php endif; ?>
    </div>
<?php endforeach; ?>
