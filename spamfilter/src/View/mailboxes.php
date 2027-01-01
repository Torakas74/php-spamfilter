<?php
/**
 * Mailbox management: list, edit form and address rules.
 *
 * @var ?string $reportAddress confirmed address of the user
 * @var string $notice
 * @var string $noticeType
 * @var array $mailboxes
 * @var ?array $editMailbox
 * @var int $editId
 * @var int $ruleMailboxId
 * @var ?array $imapTest
 * @var array $form
 * @var array $folderList
 * @var string $folderDelimiter
 * @var array $folderHints
 * @var string $folderListError
 * @var bool $useSelects
 * @var string $separator
 * @var string $delimiterLabel
 * @var string $suggestedSpam
 * @var string $suggestedQuarantine
 * @var string $selectedInbox
 * @var string $selectedSpam
 * @var string $selectedQuarantine
 * @var array $folderWarnings
 * @var array $rules
 */
use App\Support\Lang;
use App\Support\MailboxErrors;
use App\Support\Page;
use App\Support\Template;
use App\Security\Csrf;
use App\Imap\ImapService;

/** Renders a folder select box against the server list. */
$renderFolderSelect = static function (string $name, string $selected, array $folders, bool $allowEmpty = false, string $emptyLabel = '– keiner –'): string {
    $out = '<select name="' . $name . '">';
    if ($allowEmpty) {
        $out .= '<option value=""' . ($selected === '' ? ' selected' : '') . '>' . Template::e($emptyLabel) . '</option>';
    }
    $found = false;
    foreach ($folders as $folder) {
        $isSelected = strcasecmp($folder, $selected) === 0;
        if ($isSelected) {
            $found = true;
        }
        $out .= '<option value="' . Template::e($folder) . '"' . ($isSelected ? ' selected' : '') . '>'
            . Template::e($folder) . '</option>';
    }
    if (!$found && $selected !== '') {
        // The stored value is not in the server list (typo, folder renamed).
        $out .= '<option value="' . Template::e($selected) . '" selected>'
            . Template::e($selected) . ' (' . Lang::t('not_on_server', 'not on the server') . ')</option>';
    }

    return $out . '</select>';
};
?>

<?php if ($notice !== ''): ?>
    <div class="alert <?= Template::e($noticeType) ?>"><?= Template::e($notice) ?></div>
<?php endif; ?>

<h2><?= Lang::t('mailboxes_title', 'Mailboxes') ?></h2>
<div class="card">
    <?php if ($mailboxes === []): ?>
        <p><?= Lang::t('no_mailboxes', 'No mailboxes available yet.') ?></p>
    <?php else: ?>
        <table>
            <tr><th><?= Lang::t('name', 'Name') ?></th><th><?= Lang::t('address', 'Address') ?></th><th><?= Lang::t('server', 'Server') ?></th><th><?= Lang::t('mode', 'Mode') ?></th><th><?= Lang::t('active_status', 'Active') ?></th><th></th></tr>
            <?php foreach ($mailboxes as $mailbox): ?>
                <tr>
                    <td><strong><?= Template::e((string) $mailbox['name']) ?></strong></td>
                    <td><?= Template::e((string) $mailbox['imap_username']) ?></td>
                    <td><?= Template::e((string) $mailbox['imap_host']) ?>:<?= (int) $mailbox['imap_port'] ?></td>
                    <td><?= Page::badge(match ((string) $mailbox['spam_mode']) {
                        'quarantine' => Lang::t('mode_short_quarantine', 'Quarantine'),
                        'mark'       => Lang::t('mode_short_mark', 'Learning mode'),
                        'observe'    => Lang::t('mode_short_observe', 'Observation'),
                        default      => Lang::t('mode_short_spam', 'Spam folder'),
                    }, 'muted') ?></td>
                    <td><?= (int) $mailbox['enabled'] === 1 ? Page::badge(Lang::t('active_badge', 'active'), 'ok') : Page::badge(Lang::t('off', 'inactive'), 'muted') ?>
                        <?php foreach (MailboxErrors::notices($mailbox) as $text): ?>
                            <div class="small"><?= Page::badge(Lang::t('error_state', 'Error'), 'error') ?> <?= Template::e($text) ?></div>
                        <?php endforeach; ?>
                    </td>
                    <td>
                        <a class="button secondary" href="mailboxes.php?edit=<?= (int) $mailbox['id'] ?>"><?= Lang::t('edit', 'Edit') ?></a>
                        <a class="button secondary" href="mailboxes.php?mailbox=<?= (int) $mailbox['id'] ?>"><?= Lang::t('rules', 'Rules') ?></a>
                        <form method="post" class="inline"><?= Csrf::field() ?>
                            <input type="hidden" name="action" value="toggle">
                            <input type="hidden" name="id" value="<?= (int) $mailbox['id'] ?>">
                            <button type="submit" class="secondary"><?= (int) $mailbox['enabled'] === 1 ? Lang::t('deactivate', 'Deactivate') : Lang::t('activate', 'Activate') ?></button>
                        </form>
                        <form method="post" class="inline" data-confirm="<?= Template::e(sprintf(Lang::t('delete_mailbox_confirm', 'Delete mailbox "%s" with its rules, log and learned data? Mails on the server stay.'), (string) $mailbox['name'])) ?>"><?= Csrf::field() ?>
                            <input type="hidden" name="action" value="delete">
                            <input type="hidden" name="id" value="<?= (int) $mailbox['id'] ?>">
                            <button type="submit" class="danger"><?= Lang::t('delete_mailbox', 'Delete') ?></button>
                        </form>
                    </td>
                </tr>
            <?php endforeach; ?>
        </table>
    <?php endif; ?>
</div>

<h2><?= $editMailbox !== null ? Lang::t('edit_mailbox', 'Edit mailbox') : Lang::t('new_mailbox', 'New mailbox') ?></h2>

<?php if ($imapTest !== null): ?>
    <?php if ($folderListError !== ''): ?>
        <div class="alert"><?= sprintf(Lang::t('imap_test_failed', 'IMAP test failed: %s'), Template::e($folderListError)) ?></div>
        <p class="small"><?= Lang::t('imap_test_hint', 'Check server, port, username, password and encryption. Folders can also be entered manually; folder selection appears as soon as the test succeeds.') ?></p>
    <?php elseif ($folderList !== []): ?>
        <?php $roleLabels = ['inbox' => Lang::t('inbox', 'Inbox'), 'spam' => Lang::t('as_spam', 'Spam folder'), 'quarantine' => Lang::t('as_quarantine', 'Quarantine')]; ?>
        <div class="card">
            <h3 style="margin-top:0"><?= sprintf(Lang::t('server_folders', 'Folders on server (%d)'), count($folderList)) ?></h3>
            <p class="small"><?= Lang::t('imap_test_info', 'These folders were reported by the IMAP server for the mailbox. Click "Use as..." for a folder to select it in the form below, or select it from the dropdowns.') ?>
                <?= Lang::t('folder_separator', 'Folder separator') ?>: <code><?= Template::e($separator) ?></code> (<?= Template::e($delimiterLabel) ?>).</p>
            <table>
                <tr><th><?= Lang::t('file_folder', 'Folder') ?></th><th><?= Lang::t('suggestion', 'Suggestion') ?></th><th><?= Lang::t('action', 'Use as') ?></th></tr>
                <?php foreach ($folderList as $folder): ?>
                    <?php
                    $leaf = ImapService::folderLeaf($folder, $separator);
                    $hintLabels = [];
                    foreach ($roleLabels as $role => $label) {
                        if (($folderHints[$role] ?? '') === $folder) {
                            $hintLabels[] = $label;
                        }
                    }
                    ?>
                    <tr>
                        <td class="mono"><?= Template::e($folder) ?></td>
                        <td><?= $hintLabels !== [] ? Page::badge(implode(', ', $hintLabels), 'ok') : '<span class="muted">–</span>' ?></td>
                        <td>
                            <button type="button" class="secondary folder-pick" data-target="inbox_folder" data-value="<?= Template::e($folder) ?>"><?= Lang::t('as_inbox', 'As Inbox') ?></button>
                            <button type="button" class="secondary folder-pick" data-target="spam_folder" data-value="<?= Template::e($folder) ?>"><?= Lang::t('as_spam', 'As Spam folder') ?></button>
                            <button type="button" class="secondary folder-pick" data-target="quarantine_folder" data-value="<?= Template::e($folder) ?>"><?= Lang::t('as_quarantine', 'As Quarantine') ?></button>
                        </td>
                    </tr>
                    <tr><td colspan="3" class="small" style="padding-top:0"><?= Lang::t('folder_name_server', 'Name on server') ?>: <span class="mono"><?= Template::e($leaf) ?></span></td></tr>
                <?php endforeach; ?>
            </table>
            <?php if ($folderHints !== []): ?>
                <?php
                $hintParts = [];
                foreach ($roleLabels as $role => $label) {
                    if (isset($folderHints[$role])) {
                        $hintParts[] = $label . ' = <span class="mono">' . Template::e($folderHints[$role]) . '</span>';
                    }
                }
                ?>
                <p class="small"><?= Lang::t('suggestion_based_on_names', 'Suggestion based on names:') ?> <?= implode(' · ', $hintParts) ?></p>
            <?php endif; ?>
            <p class="small"><?= Lang::t('imap_test_again', 'The folder list is checked again when saving – a folder that does not exist on the server will be reported.') ?></p>
        </div>
    <?php endif; ?>
<?php endif; ?>

<div class="card">
    <form method="post" action="mailboxes.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="save">
        <input type="hidden" name="id" value="<?= (int) $form['id'] ?>">

        <?php foreach (MailboxErrors::notices($editMailbox ?? []) as $text): ?>
            <div class="alert error"><?= Template::e($text) ?></div>
        <?php endforeach; ?>

        <h3><?= Lang::t('general', 'General') ?></h3>
        <label><?= Lang::t('display_name', 'Display name') ?></label>
        <input type="text" name="name" value="<?= Template::e((string) $form['name']) ?>" required>
        <label><?= Lang::t('threshold', 'Threshold (probability, 0.10–0.99)') ?></label>
        <input type="text" name="threshold" value="<?= Template::e((string) $form['threshold']) ?>">
        <label><?= Lang::t('storage', 'Storage') ?></label>
        <select name="spam_mode">
            <option value="spam"<?= (string) $form['spam_mode'] === 'spam' ? ' selected' : '' ?>><?= Lang::t('mode_spam_folder', 'Directly into the spam folder') ?></option>
            <option value="quarantine"<?= (string) $form['spam_mode'] === 'quarantine' ? ' selected' : '' ?>><?= Lang::t('mode_quarantine', 'Into a quarantine folder (with confirmation)') ?></option>
            <option value="mark"<?= (string) $form['spam_mode'] === 'mark' ? ' selected' : '' ?>><?= Lang::t('mode_learn', 'Learning mode: mark in subject only, leave in inbox') ?></option>
            <option value="observe"<?= (string) $form['spam_mode'] === 'observe' ? ' selected' : '' ?>><?= Lang::t('mode_observe', 'Observation mode: only log, change nothing') ?></option>
        </select>

        <?php $saVal = $form['sa_enabled'] === null ? '' : ((int) $form['sa_enabled'] === 1 ? '1' : '0'); ?>
        <label><?= Lang::t('sa_engine', 'SpamAssassin (rules engine)') ?></label>
        <select name="sa_enabled">
            <option value=""<?= $saVal === '' ? ' selected' : '' ?>><?= Lang::t('global_setting', 'Use global setting') ?></option>
            <option value="1"<?= $saVal === '1' ? ' selected' : '' ?>><?= Lang::t('active_badge', 'Activated') ?></option>
            <option value="0"<?= $saVal === '0' ? ' selected' : '' ?>><?= Lang::t('off', 'Deactivated') ?></option>
        </select>
        <label><?= Lang::t('subject_prefix', 'Subject prefix (learning mode)') ?></label>
        <input type="text" name="spam_prefix" value="<?= Template::e((string) ($form['spam_prefix'] ?? '[SPAM] ')) ?>" maxlength="50">
        <?php
        $learningValue = '';
        if (!empty($form['learning_until'])) {
            $ts = strtotime((string) $form['learning_until']);
            $learningValue = $ts !== false ? date('Y-m-d', $ts) : '';
        }
        ?>
        <label><?= Lang::t('learning_until', 'Learning mode until (date, empty = indefinite)') ?></label>
        <input type="date" name="learning_until" value="<?= Template::e($learningValue) ?>">
        <p class="muted"><?= Lang::t('learning_info', 'In learning mode, every message recognized as spam remains in the inbox and only gets the prefix in the subject (e.g. [SPAM]). This way, you can see directly what the filter would have recognized without moving anything. After the date has passed, the mailbox automatically switches back to spam folder mode.') ?></p>
        <label><?= Lang::t('quarantine_folder', 'Quarantine folder (only in quarantine mode)') ?></label>
        <?php if ($useSelects): ?>
            <?= $renderFolderSelect('quarantine_folder', $selectedQuarantine, $folderList, true, '– ' . Lang::t('none', 'none') . ' –') ?>
        <?php else: ?>
            <input type="text" name="quarantine_folder" value="<?= Template::e($selectedQuarantine) ?>" placeholder="<?= Template::e($suggestedQuarantine) ?>">
        <?php endif; ?>
        <label><?= Lang::t('quarantine_days', 'Quarantine period in days') ?></label>
        <input type="number" name="quarantine_days" min="1" max="90" value="<?= (int) $form['quarantine_days'] ?>">
        <label><?= Lang::t('spam_retention_days', 'Retention in spam folder in days (0 = never delete)') ?></label>
        <input type="number" name="spam_retention_days" min="0" max="365" value="<?= (int) $form['spam_retention_days'] ?>">

        <h3><?= Lang::t('imap_settings', 'IMAP') ?></h3>
        <label><?= Lang::t('server', 'Server') ?></label>
        <input type="text" name="imap_host" value="<?= Template::e((string) $form['imap_host']) ?>" required>
        <label><?= Lang::t('port', 'Port') ?></label>
        <input type="number" name="imap_port" min="1" max="65535" value="<?= (int) $form['imap_port'] ?>">
        <label><?= Lang::t('username', 'Username (email address)') ?></label>
        <input type="text" name="imap_username" value="<?= Template::e((string) $form['imap_username']) ?>" required>
        <label><?= Lang::t('password', 'Password') ?><?= $editMailbox !== null ? ' (' . Lang::t('if_changed', 'only if changed') . ')' : '' ?></label>
        <input type="password" name="imap_password" autocomplete="new-password"<?= $editMailbox === null ? ' required' : '' ?>>
        <label><?= Lang::t('encryption', 'Encryption') ?></label>
        <select name="imap_encryption">
            <?php foreach (['ssl' => 'SSL/TLS (Port 993)', 'tls' => 'STARTTLS', 'none' => Lang::t('none', 'none')] as $value => $label): ?>
                <option value="<?= $value ?>"<?= (string) $form['imap_encryption'] === $value ? ' selected' : '' ?>><?= $label ?></option>
            <?php endforeach; ?>
        </select>
        <label><input type="checkbox" name="imap_validate_cert" value="1"<?= (int) $form['imap_validate_cert'] === 1 ? ' checked' : '' ?>> <?= Lang::t('imap_validate_cert', 'Validate server certificate') ?></label>
        <label><?= Lang::t('folder_separator', 'Folder separator') ?></label>
        <input type="text" name="folder_separator" value="<?= Template::e($separator) ?>" maxlength="4" style="max-width:90px">
        <?php if ($useSelects): ?>
            <span class="small"><?= sprintf(
                Lang::t('server_detected', 'detected by server: %s (%s) – this is how folders are written on the server.'),
                '<code>' . Template::e($separator) . '</code>',
                Template::e($delimiterLabel)
            ) ?></span>
        <?php else: ?>
            <span class="small"><?= Lang::t('folder_hint', 'for most servers . (e.g. INBOX.Spam), for some / (e.g. INBOX/Spam). Automatically detected after "Test IMAP".') ?></span>
        <?php endif; ?>

        <?php if ($useSelects): ?>
            <label><?= Lang::t('inbox', 'Inbox') ?></label>
            <?= $renderFolderSelect('inbox_folder', $selectedInbox, $folderList) ?>
            <label><?= Lang::t('as_spam', 'Spam folder') ?></label>
            <?= $renderFolderSelect('spam_folder', $selectedSpam, $folderList) ?>
            <p class="small"><?= Lang::t('folder_selection_info', 'Selection from the server folder list. If the desired spam folder is missing, the filter will create it on the first run.') ?>
            </p>
            <?php if ($folderWarnings !== []): ?>
                <div class="alert warn"><?= Template::e(implode(' ', $folderWarnings)) ?>
                    <?= Lang::t('folder_reselect', 'Please select from the list or save again (the folder will then appear as a selection field).') ?></div>
            <?php endif; ?>
        <?php else: ?>
            <label><?= Lang::t('inbox', 'Inbox') ?></label>
            <input type="text" name="inbox_folder" value="<?= Template::e($selectedInbox) ?>">
            <label><?= Lang::t('as_spam', 'Spam folder') ?></label>
            <input type="text" name="spam_folder" value="<?= Template::e($selectedSpam) ?>">
            <p class="small"><?= Lang::t('imap_hint', 'After "Test IMAP", the server folder list appears here as selection fields – then do not type anything manually.') ?></p>
        <?php endif; ?>

        <h3><?= Lang::t('smtp_settings', 'SMTP (for daily report and emergency mails)') ?></h3>
        <label><?= Lang::t('server', 'Server') ?></label>
        <input type="text" name="smtp_host" value="<?= Template::e((string) $form['smtp_host']) ?>" placeholder="<?= Lang::t('global_vorgabe', 'empty = global setting') ?>">
        <p class="small"><?= Lang::t('smtp_port_hint', 'Port and encryption below only apply if a server is entered here.') ?></p>
        <label><?= Lang::t('port', 'Port') ?></label>
        <input type="number" name="smtp_port" min="1" max="65535" value="<?= (int) $form['smtp_port'] ?>">
        <label><?= Lang::t('username', 'Username') ?></label>
        <input type="text" name="smtp_username" value="<?= Template::e((string) $form['smtp_username']) ?>">
        <label><?= Lang::t('password', 'Password') ?><?= $editMailbox !== null ? ' (' . Lang::t('if_changed', 'only if changed') . ')' : '' ?></label>
        <input type="password" name="smtp_password" autocomplete="new-password">
        <label><?= Lang::t('encryption', 'Encryption') ?></label>
        <select name="smtp_encryption">
            <?php foreach (['ssl' => 'SSL/TLS (Port 465)', 'tls' => 'STARTTLS', 'none' => Lang::t('none', 'none')] as $value => $label): ?>
                <option value="<?= $value ?>"<?= (string) $form['smtp_encryption'] === $value ? ' selected' : '' ?>><?= $label ?></option>
            <?php endforeach; ?>
        </select>
        <label><?= Lang::t('sender_address', 'Sender address') ?></label>
        <input type="text" name="smtp_from_addr" value="<?= Template::e((string) $form['smtp_from_addr']) ?>">

        <h3><?= Lang::t('daily_report', 'Daily report') ?></h3>
        <label><input type="checkbox" name="report_enabled" value="1"<?= (int) $form['report_enabled'] === 1 ? ' checked' : '' ?>> <?= Lang::t('send_daily_report', 'Send daily report') ?></label>
        <p class="small"><?= $reportAddress !== null
            ? sprintf(Lang::t('u.report_goes_to', 'Reports and test mails go to your confirmed address %s.'), '<strong>' . Template::e($reportAddress) . '</strong>')
            : Lang::t('u.report_needs_address', 'Reports are only sent once you have confirmed your email address on the <a href="security.php">Security</a> page.') ?></p>
        <label><?= Lang::t('sending_hour', 'Sending hour') ?></label>
        <input type="number" name="report_hour" min="0" max="23" value="<?= (int) $form['report_hour'] ?>">

        <h3><?= Lang::t('detection', 'Detection') ?></h3>
        <label><?= Lang::t('bayes_backend', 'Bayes backend') ?></label>
        <select name="bayes_backend">
            <?php foreach (['gecka' => 'gecka (language background tables)', 'byjg' => 'byjg (Robinson-Fisher, PHP 8.3+ only)', 'custom' => 'custom implementation'] as $value => $label): ?>
                <option value="<?= $value ?>"<?= (string) $form['bayes_backend'] === $value ? ' selected' : '' ?>><?= $label ?></option>
            <?php endforeach; ?>
        </select>
        <label><input type="checkbox" name="use_bayes" value="1"<?= (int) $form['use_bayes'] === 1 ? ' checked' : '' ?>> <?= Lang::t('use_bayes', 'Use Bayes') ?></label>
        <label><input type="checkbox" name="use_heuristics" value="1"<?= (int) $form['use_heuristics'] === 1 ? ' checked' : '' ?>> <?= Lang::t('use_heuristics', 'Use heuristics') ?></label>
        <label><input type="checkbox" name="use_blacklists" value="1"<?= (int) $form['use_blacklists'] === 1 ? ' checked' : '' ?>> <?= Lang::t('use_blacklists', 'Use blacklists') ?></label>
        <label><input type="checkbox" name="use_dnsbl" value="1"<?= (int) $form['use_dnsbl'] === 1 ? ' checked' : '' ?>> <?= Lang::t('use_dnsbl', 'Use DNSBL') ?></label>
        <label><input type="checkbox" name="auto_learn_spam" value="1"<?= (int) $form['auto_learn_spam'] === 1 ? ' checked' : '' ?>> <?= Lang::t('auto_learn_spam', 'Auto-learn from spam folder') ?></label>

        <p><button type="submit"><?= Lang::t('save', 'Save') ?></button></p>
    </form>

    <?php if ($editMailbox !== null): ?>
        <hr>
        <h3><?= Lang::t('test_connection', 'Test connection') ?></h3>
        <p class="small"><?= Lang::t('test_imap_info', '"Test IMAP" logs into the server with the saved credentials and shows all folders of the mailbox at the top of the page. Apply changes in the form first with "Save", then test.') ?></p>
        <form method="post" class="inline"><?= Csrf::field() ?>
            <input type="hidden" name="action" value="test_imap">
            <input type="hidden" name="id" value="<?= (int) $editId ?>">
            <button type="submit" class="secondary"><?= Lang::t('test_imap', 'Test IMAP') ?></button>
        </form>
        <form method="post" class="inline"><?= Csrf::field() ?>
            <input type="hidden" name="action" value="test_smtp">
            <input type="hidden" name="id" value="<?= (int) $editId ?>">
            <button type="submit" class="secondary"><?= Lang::t('test_smtp', 'Test SMTP') ?></button>
        </form>
    <?php endif; ?>
</div>

<?php if ($ruleMailboxId > 0): ?>
    <h2><?= sprintf(Lang::t('rule_mailbox_title', 'Address rules for mailbox #%d'), (int) $ruleMailboxId) ?></h2>
    <div class="card">
        <p class="small"><?= Lang::t('rule_info', 'Pattern: * and % = any character string, ? = one character, \ = escaping. A pattern without @ is considered a domain pattern. Example: *@gmx.de, *@*.gmx.de, info@gmx.de. Precedence by specificity: exact address > address pattern > exact domain > domain pattern.') ?></p>
        <table>
            <tr><th><?= Lang::t('kind', 'Kind') ?></th><th><?= Lang::t('pattern', 'Pattern') ?></th><th><?= Lang::t('field', 'Field') ?></th><th><?= Lang::t('effect', 'Effect') ?></th><th><?= Lang::t('scope', 'Scope') ?></th><th></th></tr>
            <?php foreach ($rules as $rule): ?>
                <tr>
                    <td><?= (string) $rule['kind'] === 'whitelist' ? Page::badge(Lang::t('whitelist', 'Whitelist'), 'ok') : Page::badge(Lang::t('blacklist', 'Blacklist'), 'error') ?></td>
                    <td class="mono"><?= Template::e((string) $rule['pattern']) ?></td>
                    <td><?= Template::e((string) $rule['field']) ?></td>
                    <td><?= (int) $rule['hard'] === 1 ? Lang::t('hard_spam', 'Forces spam') : ((int) $rule['points'] . ' ' . Lang::t('points', 'Points')) ?></td>
                    <td><?= Template::e(match ((string) $rule['scope']) {
                        'global' => Lang::t('global', 'global'),
                        'user'   => Lang::t('u.all_own_mailboxes', 'all my mailboxes'),
                        default  => Lang::t('u.only_mailbox', 'this mailbox'),
                    }) ?></td>
                    <td>
                        <?php if ($rule['editable']): ?>
                        <form method="post" class="inline"><?= Csrf::field() ?>
                            <input type="hidden" name="action" value="rule_delete">
                            <input type="hidden" name="rule_id" value="<?= (int) $rule['id'] ?>">
                            <input type="hidden" name="rule_mailbox_id" value="<?= (int) $ruleMailboxId ?>">
                            <button type="submit" class="danger"><?= Lang::t('delete', 'Delete') ?></button>
                        </form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
        </table>

        <h3><?= Lang::t('new_rule', 'New rule') ?></h3>
        <form method="post" action="mailboxes.php">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="rule_save">
            <input type="hidden" name="rule_mailbox_id" value="<?= (int) $ruleMailboxId ?>">
            <label><?= Lang::t('kind', 'Kind') ?></label>
            <select name="rule_kind">
                <option value="whitelist"><?= Lang::t('whitelist_never_move', 'Whitelist (never move)') ?></option>
                <option value="blacklist"><?= Lang::t('blacklist', 'Blacklist') ?></option>
            </select>
            <label><?= Lang::t('pattern', 'Pattern') ?></label>
            <input type="text" name="rule_pattern" placeholder="*@gmx.de" required>
            <label><?= Lang::t('field', 'Field') ?></label>
            <select name="rule_field">
                <?php foreach (['from_email' => Lang::t('from_email', 'Sender address'), 'from_domain' => Lang::t('from_domain', 'Sender domain'), 'subject' => Lang::t('subject', 'Subject'), 'body' => Lang::t('body', 'Text')] as $value => $label): ?>
                    <option value="<?= $value ?>"><?= $label ?></option>
                <?php endforeach; ?>
            </select>
            <label><?= Lang::t('scope', 'Scope') ?></label>
            <select name="rule_scope">
                <option value="mailbox"><?= Lang::t('only_this_mailbox', 'only this mailbox') ?></option>
                <option value="user"><?= Lang::t('u.all_own_mailboxes', 'all my mailboxes') ?></option>
            </select>
            <label><?= Lang::t('points_blacklist', 'Points (for blacklist)') ?></label>
            <input type="number" name="rule_points" value="5" min="0" max="50">
            <label><input type="checkbox" name="rule_hard" value="1"> <?= Lang::t('rule_hard_label', 'Rule forces spam regardless of threshold') ?></label>
            <p><button type="submit"><?= Lang::t('create_rule', 'Create rule') ?></button></p>
        </form>

        <h3><?= Lang::t('rule_test', 'Test rule') ?></h3>
        <form method="post" action="mailboxes.php">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="rule_test">
            <input type="hidden" name="test_mailbox_id" value="<?= (int) $ruleMailboxId ?>">
            <label><?= Lang::t('address', 'Address') ?></label>
            <input type="text" name="test_address" placeholder="info@example.org">
            <p><button type="submit" class="secondary"><?= Lang::t('check', 'Check') ?></button></p>
        </form>
    </div>
<?php endif; ?>
