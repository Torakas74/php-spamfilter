<?php
/**
 * User management (admin only).
 *
 * @var array<int,array<string,mixed>> $users
 * @var ?array{name:string,link:string} $invitation
 */
use App\Security\Auth;
use App\Security\Csrf;
use App\Security\Users;
use App\Support\Lang;
use App\Support\Page;
use App\Support\Template;
?>
<?php if ($invitation !== null): ?>
    <div class="alert ok">
        <p><?= sprintf(Lang::t('u.invite_link_for', 'Invitation link for %s – valid for %d hours, shown only now:'), '<strong>' . Template::e($invitation['name']) . '</strong>', Users::INVITE_HOURS) ?></p>
        <p class="mono small" style="word-break:break-all"><?= Template::e($invitation['link']) ?></p>
    </div>
<?php endif; ?>

<h2><?= Lang::t('u.invite_new', 'Invite a user') ?></h2>
<div class="card">
    <form method="post" action="users.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="create">
        <label for="username"><?= Lang::t('u.username', 'User name') ?></label>
        <input type="text" id="username" name="username" maxlength="60" autocapitalize="none" autocomplete="off" required>
        <label for="email"><?= Lang::t('u.email_optional', 'Email address (optional)') ?></label>
        <input type="email" id="email" name="email" maxlength="190" autocomplete="off">
        <p><button type="submit"><?= Lang::t('u.create_link', 'Create invitation link') ?></button></p>
    </form>
</div>

<h2><?= Lang::t('u.users', 'Users') ?></h2>
<div class="card">
    <table>
        <tr><th><?= Lang::t('u.username', 'User name') ?></th><th><?= Lang::t('u.state', 'State') ?></th><th><?= Lang::t('u.last_login', 'Last sign-in') ?></th><th><?= Lang::t('u.mailbox_limit', 'Mailbox limit') ?></th><th></th></tr>
        <?php foreach ($users as $user): ?>
            <?php $id = (int) $user['id']; $isAdmin = $user['role'] === 'admin'; ?>
            <tr>
                <td><?= Template::e($user['username']) ?><?php if ($user['email'] !== ''): ?><br><span class="small"><?= Template::e($user['email']) ?></span><?php endif; ?></td>
                <td>
                    <?php if ((int) $user['active'] !== 1): ?>
                        <?= Page::badge(Lang::t('u.disabled', 'disabled'), 'error') ?>
                    <?php elseif ($user['password_hash'] === ''): ?>
                        <?= Page::badge(Lang::t('u.invited', 'invited'), 'muted') ?>
                    <?php elseif (!Auth::hasSecondFactor($id)): ?>
                        <?= Page::badge(Lang::t('u.no_second_factor', 'no second factor'), 'warn') ?>
                    <?php else: ?>
                        <?= Page::badge($isAdmin ? Lang::t('u.admin', 'administrator') : Lang::t('u.active', 'active'), 'ok') ?>
                    <?php endif; ?>
                </td>
                <td><?= Page::dateTime($user['last_login_at']) ?></td>
                <td>
                    <?php if (!$isAdmin): ?>
                        <form method="post" action="users.php" class="inline">
                            <?= Csrf::field() ?><input type="hidden" name="action" value="limit"><input type="hidden" name="user_id" value="<?= $id ?>">
                            <input type="number" name="max_mailboxes" value="<?= (int) $user['max_mailboxes'] ?>" min="0" max="50" style="width:5em">
                            <button type="submit" class="secondary"><?= Lang::t('u.save', 'Save') ?></button>
                        </form>
                    <?php else: ?>–<?php endif; ?>
                </td>
                <td>
                    <form method="post" action="users.php" class="inline">
                            <?= Csrf::field() ?><input type="hidden" name="action" value="rename"><input type="hidden" name="user_id" value="<?= $id ?>">
                            <input type="text" name="username" value="<?= Template::e($user['username']) ?>" maxlength="60" style="width:10em" autocapitalize="none">
                            <button type="submit" class="secondary"><?= Lang::t('u.rename', 'Rename') ?></button>
                    </form>
                    <?php if (!$isAdmin): ?>
                        <form method="post" action="users.php" class="inline">
                            <?= Csrf::field() ?><input type="hidden" name="user_id" value="<?= $id ?>">
                            <label class="small"><input type="checkbox" name="reset_factor" value="1"> <?= Lang::t('u.reset_factor', 'also reset second factor') ?></label>
                            <?php if ($user['email'] !== ''): ?>
                                <button type="submit" name="action" value="mail"><?= Lang::t('u.send_mail', 'Send by email') ?></button>
                            <?php endif; ?>
                            <button type="submit" name="action" value="invite" class="secondary"><?= Lang::t('u.show_link', 'Show link') ?></button>
                        </form>
                        <form method="post" action="users.php" class="inline">
                            <?= Csrf::field() ?><input type="hidden" name="action" value="toggle"><input type="hidden" name="user_id" value="<?= $id ?>">
                            <button type="submit" class="secondary"><?= (int) $user['active'] === 1 ? Lang::t('u.disable', 'Disable') : Lang::t('u.enable', 'Enable') ?></button>
                        </form>
                        <form method="post" action="users.php" class="inline" data-confirm="<?= Template::e(sprintf(Lang::t('u.delete_confirm_data', 'Really delete user "%s" with all mailboxes, rules, logs and learned data? Mails on the mail server stay.'), (string) $user['username'])) ?>">
                            <?= Csrf::field() ?><input type="hidden" name="action" value="delete"><input type="hidden" name="user_id" value="<?= $id ?>">
                            <button type="submit" class="danger"><?= Lang::t('delete_button', 'Delete') ?></button>
                        </form>
                    <?php endif; ?>
                </td>
            </tr>
        <?php endforeach; ?>
    </table>
</div>
