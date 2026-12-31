<?php
/**
 * Rule management: global and mailbox-specific address rules.
 *
 * @var array $rules
 * @var array $mailboxes the user's own (empty for the admin)
 * @var bool $admin
 */
use App\Support\Lang;
use App\Support\Page;
use App\Support\Template;
use App\Security\Csrf;
?>

<style>
table td { vertical-align: middle; }
table td form.inline { display: inline; margin: 0; }
</style>

<h2><?= Lang::t('rules', 'Rule management') ?></h2>
<div class="card">
    <?php if ($rules === []): ?>
        <p class="small"><?= Lang::t('no_rules', 'No rules available.') ?></p>
    <?php else: ?>
        <table>
            <tr><th><?= Lang::t('kind', 'Kind') ?></th><th><?= Lang::t('pattern', 'Pattern') ?></th><th><?= Lang::t('field', 'Field') ?></th><th><?= Lang::t('effect', 'Effect') ?></th><th><?= Lang::t('action', 'Action') ?></th><th><?= Lang::t('scope', 'Scope') ?></th><th></th></tr>
            <?php foreach ($rules as $rule): ?>
                <tr>
                    <td><?= (string) $rule['kind'] === 'whitelist' ? Page::badge(Lang::t('whitelist', 'Whitelist'), 'ok') : Page::badge(Lang::t('blacklist', 'Blacklist'), 'error') ?></td>
                    <td class="mono"><?= Template::e((string) $rule['pattern']) ?></td>
                    <td><?= Template::e((string) $rule['field']) ?></td>
                    <td><?= (int) $rule['hard'] === 1 ? Lang::t('hard_spam', 'forces spam') : ((int) $rule['points'] . ' ' . Lang::t('points', 'points')) ?></td>
                    <td><?= Template::e((string) ($rule['action'] ?? 'move')) ?></td>
                    <td><?= Template::e(match ((string) $rule['scope']) {
                        'global' => Lang::t('global', 'global'),
                        'user'   => Lang::t('u.all_own_mailboxes', 'all my mailboxes'),
                        default  => Lang::t('mailbox', 'Mailbox') . ' ' . (array_column($mailboxes, 'name', 'id')[$rule['mailbox_id']] ?? '#' . (int) $rule['mailbox_id']),
                    }) ?></td>
                    <td>
                        <button type="button" class="secondary" data-rule-edit='<?= json_encode($rule, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP) ?>'><?= Lang::t('edit', 'Edit') ?></button>
                        <form method="post" class="inline">
                            <?= Csrf::field() ?>
                            <input type="hidden" name="action" value="rule_delete">
                            <input type="hidden" name="rule_id" value="<?= (int) $rule['id'] ?>">
                            <button type="submit" class="danger"><?= Lang::t('delete', 'Delete') ?></button>
                        </form>
                    </td>
                </tr>
            <?php endforeach; ?>
        </table>
    <?php endif; ?>
</div>

<h2 id="rule-form-title"><?= Lang::t('new_rule', 'New rule') ?></h2>
<div class="card">
    <form method="post" action="rules.php" id="rule-form">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="rule_save">
        <input type="hidden" name="rule_id" value="0" id="rule-id">
        <label><?= Lang::t('kind', 'Kind') ?></label>
        <select name="rule_kind" id="rule-kind">
            <option value="whitelist"><?= Lang::t('whitelist_never_move', 'Whitelist (never move)') ?></option>
            <option value="blacklist"><?= Lang::t('blacklist', 'Blacklist') ?></option>
        </select>
        <label><?= Lang::t('pattern', 'Pattern') ?></label>
        <input type="text" name="rule_pattern" id="rule-pattern" placeholder="*@gmx.de" required>
        <label><?= Lang::t('field', 'Field') ?></label>
        <select name="rule_field" id="rule-field">
            <?php foreach (['from_email' => Lang::t('from_email', 'Sender address'), 'from_domain' => Lang::t('from_domain', 'Sender domain'), 'subject' => Lang::t('subject', 'Subject'), 'body' => Lang::t('body', 'Text')] as $value => $label): ?>
                <option value="<?= $value ?>"><?= $label ?></option>
            <?php endforeach; ?>
        </select>
        <?php if ($admin): ?>
            <p class="small"><?= Lang::t('u.admin_rules_global', 'Rules of the administrator apply to all mailboxes of all users. Users can override them for their own mailboxes with a whitelist.') ?></p>
        <?php else: ?>
            <label><?= Lang::t('scope', 'Scope') ?></label>
            <select name="rule_scope" id="rule-scope">
                <option value="user"><?= Lang::t('u.all_own_mailboxes', 'all my mailboxes') ?></option>
                <option value="mailbox"><?= Lang::t('specific_mailbox', 'specific mailbox') ?></option>
            </select>
            <label><?= Lang::t('mailbox_opt', 'Mailbox (if needed)') ?></label>
            <select name="rule_mailbox_id" id="rule-mailbox-id">
                <option value="0">–</option>
                <?php foreach ($mailboxes as $m): ?>
                    <option value="<?= (int) $m['id'] ?>"><?= Template::e((string) $m['name']) ?></option>
                <?php endforeach; ?>
            </select>
        <?php endif; ?>
        <label><?= Lang::t('points_blacklist', 'Points (for blacklist)') ?></label>
        <input type="number" name="rule_points" id="rule-points" value="5" min="0" max="50">
        <label><?= Lang::t('blacklist_action', 'Blacklist action') ?></label>
        <select name="rule_action" id="rule-action">
            <option value="move"><?= Lang::t('action_move', 'Move to spam folder (default)') ?></option>
            <option value="delete"><?= Lang::t('action_delete', 'Delete immediately') ?></option>
            <option value="trial"><?= Lang::t('action_trial', 'Trial run (adjust subject to [deleted])') ?></option>
        </select>
        <label><input type="checkbox" name="rule_hard" id="rule-hard" value="1"> <?= Lang::t('rule_hard_label', 'Rule forces spam regardless of threshold') ?></label>
        <p>
            <button type="submit" id="rule-submit"><?= Lang::t('create_rule', 'Create rule') ?></button>
            <button type="button" class="secondary" id="rule-reset" style="display:none;"><?= Lang::t('cancel_reset', 'Cancel / Reset') ?></button>
        </p>
    </form>
</div>

