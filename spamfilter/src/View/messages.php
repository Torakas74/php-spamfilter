<?php
/**
 * @var array $mailboxes
 * @var array $mailbox
 * @var int $mailboxId
 * @var string $folder
 * @var array $folders
 * @var array $messages
 * @var ?array $uids
 * @var string $error
 * @var int $page
 * @var int $perPage
 * @var bool $viewAllFolders
 * @var ?\App\Imap\NormalizedMessage $detailMessage
 * @var ?\App\Spam\SpamDecision $decision
 * @var string $fullText
 * @var ?array{document:string,links:array<int,string>} $formatted
 */
use App\Support\Lang;
use App\Support\Page;
use App\Support\Template;
use App\Security\Csrf;
use App\Imap\NormalizedMessage;
?>

<div class="card">
    <form method="get" action="messages.php">
        <label><?= Template::e(Lang::t('mailbox_label')) ?></label>
        <select name="mailbox" data-autosubmit>
            <?php foreach ($mailboxes as $entry): ?>
                <option value="<?= (int) $entry['id'] ?>"<?= (int) $entry['id'] === $mailboxId ? ' selected' : '' ?>><?= Template::e($entry['name']) ?></option>
            <?php endforeach; ?>
        </select>
        <button type="submit" class="secondary"><?= Template::e(Lang::t('switch')) ?></button>
    </form>
    <p class="small"><?= Template::e(Lang::t('loaded_mailbox')) ?> <strong><?= Template::e($mailbox['name']) ?></strong> – <?= Template::e($mailbox['imap_username']) ?> @ <?= Template::e($mailbox['imap_host']) ?>:<?= (int) $mailbox['imap_port'] ?></p>
</div>

<?php if ($error !== ''): ?>
    <div class="alert">
        <?= sprintf(Lang::t('messages_load_error', 'Messages could not be loaded: %s'), Template::e($error)) ?><br>
        <span class="small">
            <?= Template::e(Lang::t('mailbox_label')) ?>: <?= Template::e($mailbox['name']) ?> (<?= Template::e($mailbox['imap_username']) ?> @ <?= Template::e($mailbox['imap_host']) ?>:<?= (int) $mailbox['imap_port'] ?>),
            <?= Lang::t('folder') ?>: <?= Template::e($folder) ?>.
            <?= sprintf(
                Lang::t('check_mailbox_mgmt', 'Please check the %s.'),
                '<a href="mailboxes.php?edit=' . (int) $mailbox['id'] . '">' . Template::e(Lang::t('mailbox_mgmt')) . '</a>'
            ) ?>
        </span>
    </div>
<?php endif; ?>

<?php if ($detailMessage instanceof NormalizedMessage): ?>
    <h2><?= Lang::t('message', 'Message') ?></h2>
    <div class="card">
        <p><strong><?= Template::e($detailMessage->subject) ?></strong></p>
        <p class="small">
            <?= Lang::t('from', 'From') ?>: <?= Template::e($detailMessage->from) ?><br>
            <?= Lang::t('date', 'Date') ?>: <?= Page::dateTime($detailMessage->sentAt) ?><br>
            UID: <?= (int) $detailMessage->uid ?>
        </p>
        <p>
            <strong><?= Lang::t('spam_score', 'Spam score') ?>:</strong> <?= number_format($decision->probability * 100, 1) ?>%<br>
            <strong><?= Lang::t('reason', 'Reason') ?>:</strong> <?= Template::e($decision->summary()) ?>
        </p>
        <?php $viewUrl = 'messages.php?mailbox=' . $mailboxId . '&folder=' . urlencode($folder) . '&uid=' . (int) $detailMessage->uid . ($page > 0 ? '&page=' . $page : ''); ?>
        <div style="margin-bottom:15px">
            <a class="button<?= $formatted === null ? '' : ' secondary' ?>" href="<?= Template::e($viewUrl) ?>&amp;view=raw"><?= Lang::t('raw_data', 'Raw data') ?></a>
            <?php if ($detailMessage->hasHtmlPart && class_exists(\DOMDocument::class)): ?>
                <a class="button<?= $formatted === null ? ' secondary' : '' ?>" href="<?= Template::e($viewUrl) ?>&amp;view=html"><?= Lang::t('mail.formatted', 'Formatted view') ?></a>
            <?php endif; ?>
        </div>
        <?php if ($formatted === null): ?>
            <pre style="white-space:pre-wrap;background:var(--subtle);color:var(--text);max-height:600px;overflow:auto"><?= Template::e($fullText) ?></pre>
        <?php else: ?>
            <p class="small"><?= Lang::t('mail.safe_note', 'Protected view: links cannot be clicked, images and external content are not loaded. Hover over a link to see its address.') ?></p>
            <iframe class="mail-view" sandbox="" referrerpolicy="no-referrer" title="<?= Lang::t('mail.formatted', 'Formatted view') ?>" srcdoc="<?= Template::e($formatted['document']) ?>"></iframe>
            <?php if ($formatted['links'] !== []): ?>
                <details class="more mail-links">
                    <summary><?= sprintf(Lang::t('mail.links', 'Link addresses in this message (%d)'), count($formatted['links'])) ?></summary>
                    <ul class="mono small">
                        <?php foreach ($formatted['links'] as $link): ?>
                            <li><?= Template::e($link) ?></li>
                        <?php endforeach; ?>
                    </ul>
                </details>
            <?php endif; ?>
        <?php endif; ?>

        <p style="margin-top:20px">
            <form method="post" class="inline"><?= Csrf::field() ?>
                <input type="hidden" name="action" value="mark_spam">
                <input type="hidden" name="uid" value="<?= (int) $detailMessage->uid ?>">
                <input type="hidden" name="from_folder" value="<?= Template::e($folder) ?>">
                <input type="hidden" name="page" value="<?= $page ?>">
                <button type="submit"><?= Lang::t('mark_as_spam', 'Mark as Spam') ?></button>
            </form>
            <?php if (trim((string) ($mailbox['quarantine_folder'] ?? '')) !== ''): ?>
                <form method="post" class="inline"><?= Csrf::field() ?>
                    <input type="hidden" name="action" value="move">
                    <input type="hidden" name="uid" value="<?= (int) $detailMessage->uid ?>">
                    <input type="hidden" name="from_folder" value="<?= Template::e($folder) ?>">
                    <input type="hidden" name="target_folder" value="<?= Template::e($mailbox['quarantine_folder']) ?>">
                    <input type="hidden" name="page" value="<?= $page ?>">
                    <button type="submit" class="secondary"><?= Lang::t('into_quarantine', 'Into quarantine') ?></button>
                </form>
            <?php endif; ?>
            <form method="post" class="inline"><?= Csrf::field() ?>
                <input type="hidden" name="action" value="mark_ham">
                <input type="hidden" name="uid" value="<?= (int) $detailMessage->uid ?>">
                <input type="hidden" name="from_folder" value="<?= Template::e($folder) ?>">
                <input type="hidden" name="page" value="<?= $page ?>">
                <button type="submit" class="secondary"><?= Lang::t('mark_as_ham', 'Mark as Ham') ?></button>
            </form>
            <form method="post" class="inline" data-confirm="<?= Lang::t('delete_confirm', 'Really delete message?') ?>"><?= Csrf::field() ?>
                <input type="hidden" name="action" value="delete">
                <input type="hidden" name="uid" value="<?= (int) $detailMessage->uid ?>">
                <input type="hidden" name="from_folder" value="<?= Template::e($folder) ?>">
                <input type="hidden" name="page" value="<?= $page ?>">
                <button type="submit" class="danger"><?= Lang::t('delete', 'Delete') ?></button>
            </form>
        </p>

        <?php if ($folders !== []): ?>
            <form method="post" style="margin-top:10px"><?= Csrf::field() ?>
                <input type="hidden" name="action" value="move">
                <input type="hidden" name="uid" value="<?= (int) $detailMessage->uid ?>">
                <input type="hidden" name="from_folder" value="<?= Template::e($folder) ?>">
                <input type="hidden" name="page" value="<?= $page ?>">
                <select name="target_folder">
                    <?php foreach ($folders as $available): ?>
                        <option value="<?= Template::e($available) ?>"><?= Template::e($available) ?></option>
                    <?php endforeach; ?>
                </select>
                <button type="submit" class="secondary"><?= Lang::t('move', 'Move') ?></button>
            </form>
        <?php endif; ?>
    </div>
<?php endif; ?>

<?php if ($error === ''): ?>
    <h2><?= Lang::t('folders', 'Folders') ?></h2>
    <div class="card">
        <p>
            <?php
            $standardFolders = [
                (string) $mailbox['inbox_folder'],
                (string) $mailbox['spam_folder'],
                (string) $mailbox['quarantine_folder'],
            ];
            foreach ($folders as $available):
                if (!$viewAllFolders && !in_array($available, $standardFolders, true)) {
                    continue;
                }
                $class = strcasecmp($available, $folder) === 0 ? 'button' : 'button secondary';
            ?>
                <a class="<?= $class ?>" href="messages.php?mailbox=<?= $mailboxId ?>&folder=<?= urlencode($available) ?>"><?= Template::e($available) ?></a>
            <?php endforeach; ?>
            <a class="button secondary" href="messages.php?mailbox=<?= $mailboxId ?>&view_all=<?= $viewAllFolders ? '0' : '1' ?>">
                <?= Template::e($viewAllFolders ? Lang::t('only_standard_folders') : Lang::t('all_folders')) ?>
            </a>
        </p>
    </div>

    <h2><?= Template::e($folder) ?></h2>
    <div class="card">
        <?php if ($messages === []): ?>
            <p class="small"><?= Template::e(Lang::t('no_messages')) ?></p>
        <?php else: ?>
            <table>
                <tr>
                    <th><?= Template::e(Lang::t('subject_col')) ?></th>
                    <th><?= Template::e(Lang::t('sender_col')) ?></th>
                    <th><?= Template::e(Lang::t('date_col')) ?></th>
                    <th></th>
                </tr>
                <?php foreach ($messages as $entry):
                    $header = $entry['header'];
                    $uid = (int) $entry['uid'];
                ?>
                    <tr>
                        <td><a href="messages.php?mailbox=<?= $mailboxId ?>&folder=<?= urlencode($folder) ?>&uid=<?= $uid ?>"><?= Template::e($header['subject'] ?? '(no subject)') ?></a></td>
                        <td><?= Template::e($header['from_addr'] ?? '') ?></td>
                        <td><?= Page::dateTime($header['sent_at'] ?? null) ?></td>
                        <td>
                            <form method="post" action="messages.php?mailbox=<?= $mailboxId ?>&folder=<?= urlencode($folder) ?>" class="inline"><?= Csrf::field() ?>
                                <input type="hidden" name="action" value="mark_spam">
                                <input type="hidden" name="uid" value="<?= $uid ?>">
                                <input type="hidden" name="from_folder" value="<?= Template::e($folder) ?>">
                                <input type="hidden" name="page" value="<?= $page ?>">
                                <button type="submit" class="secondary"><?= Lang::t('spam', 'Spam') ?></button>
                            </form>
                            <?php if (trim((string) ($mailbox['quarantine_folder'] ?? '')) !== ''): ?>
                                <form method="post" action="messages.php?mailbox=<?= $mailboxId ?>&folder=<?= urlencode($folder) ?>" class="inline"><?= Csrf::field() ?>
                                    <input type="hidden" name="action" value="move">
                                    <input type="hidden" name="uid" value="<?= $uid ?>">
                                    <input type="hidden" name="from_folder" value="<?= Template::e($folder) ?>">
                                    <input type="hidden" name="target_folder" value="<?= Template::e($mailbox['quarantine_folder']) ?>">
                                    <input type="hidden" name="page" value="<?= $page ?>">
                                    <button type="submit" class="secondary"><?= Lang::t('quarantine', 'Quarantine') ?></button>
                                </form>
                            <?php endif; ?>
                            <form method="post" action="messages.php?mailbox=<?= $mailboxId ?>&folder=<?= urlencode($folder) ?>" class="inline"><?= Csrf::field() ?>
                                <input type="hidden" name="action" value="mark_ham">
                                <input type="hidden" name="uid" value="<?= $uid ?>">
                                <input type="hidden" name="from_folder" value="<?= Template::e($folder) ?>">
                                <input type="hidden" name="page" value="<?= $page ?>">
                                <button type="submit" class="secondary"><?= Lang::t('ham', 'Ham') ?></button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
            </table>

            <p class="small">
                <?php $total = (int) ceil(count($uids) / $perPage); ?>
                <?php if ($page > 0): ?>
                    <a class="button secondary" href="messages.php?mailbox=<?= $mailboxId ?>&folder=<?= urlencode($folder) ?>&page=<?= $page - 1 ?>"><?= Template::e(Lang::t('previous')) ?></a>
                <?php endif; ?>
                <?= Lang::t('page', 'Page') ?>
                <?php for ($i = 0; $i < $total; $i++): ?>
                    <?php if ($i === $page): ?>
                        <strong><?= $i + 1 ?></strong>
                    <?php else: ?>
                        <a href="messages.php?mailbox=<?= $mailboxId ?>&folder=<?= urlencode($folder) ?>&page=<?= $i ?>"><?= $i + 1 ?></a>
                    <?php endif; ?>
                <?php endfor; ?>
                / <?= $total ?>
                <?php if ($page < $total - 1): ?>
                    <a class="button secondary" href="messages.php?mailbox=<?= $mailboxId ?>&folder=<?= urlencode($folder) ?>&page=<?= $page + 1 ?>"><?= Template::e(Lang::t('next')) ?></a>
                <?php endif; ?>
            </p>
        <?php endif; ?>
    </div>
<?php endif; ?>
