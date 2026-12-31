<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Config\Config;
use App\Security\AccountRecovery;
use App\Security\Csrf;
use App\Security\Users;
use App\Support\Audit;
use App\Support\Lang;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;

Page::requireAdmin();

if (Request::isPost()) {
    if (!Csrf::checkRequest()) {
        Request::flash('error', Lang::t('x.the_form_has_expired_please_try_again', 'The form has expired. Please try again.'));
        Request::redirect('users.php');
    }

    $action = (string) Request::post('action', '');
    $id = Request::postInt('user_id', 0);
    // By mail to the user or, if that is not possible, once for copying.
    $invite = static function (int $userId, bool $resetFactor, bool $byMail): void {
        $user = Users::find($userId) ?? [];
        $address = Users::verifiedEmail($userId) ?? (string) ($user['email'] ?? '');
        if ($byMail && $address !== '') {
            if (AccountRecovery::sendLink($userId, 'invite', $resetFactor, $address)) {
                Request::flash('ok', sprintf(Lang::t('u.link_mailed', 'The link was sent to %s.'), $address));

                return;
            }
            Request::flash('error', Lang::t('u.link_mail_failed', 'The email could not be sent. Please pass on the link shown here yourself.'));
        }
        // The link is shown only once; only its hash is stored.
        $_SESSION['_invite'] = [
            'name' => (string) ($user['username'] ?? ''),
            'link' => rtrim(AccountRecovery::baseUrl() ?? Config::baseUrl(), '/') . '/invite.php?token=' . Users::createToken($userId, 'invite', $resetFactor),
        ];
        if (($user['password_hash'] ?? '') !== '') {
            AccountRecovery::notify($userId, 'link');
        }
    };

    if ($action === 'create') {
        $name = (string) Request::post('username', '');
        $email = trim((string) Request::post('email', ''));
        if (!Users::isValidName($name)) {
            Request::flash('error', Lang::t('u.invalid_username', 'User name: 3 to 60 characters; letters, digits and . _ @ -'));
        } elseif ($email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            Request::flash('error', Lang::t('u.invalid_email', 'The email address is invalid.'));
        } elseif (Users::findByName($name) !== null) {
            Request::flash('error', Lang::t('u.username_taken', 'This user name already exists.'));
        } else {
            $newId = Users::create($name, $email);
            Audit::log('user.create', 'user', (string) $newId);
            $invite($newId, false, $email !== '');
        }
    } else {
        $user = Users::find($id);
        // The admin manages themselves through the "Security" page; here only the name is changed.
        if ($user === null || ($user['role'] === 'admin' && $action !== 'rename')) {
            Request::flash('error', Lang::t('u.unknown_user', 'Unknown user.'));
        } elseif ($action === 'invite' || $action === 'mail') {
            // The second factor is only dropped when the link is redeemed, not now already.
            Audit::log('user.invite', 'user', (string) $id, ['reset_factor' => Request::postBool('reset_factor'), 'by' => $action]);
            $invite($id, Request::postBool('reset_factor'), $action === 'mail');
        } elseif ($action === 'toggle') {
            Users::setActive($id, (int) $user['active'] !== 1);
            Audit::log((int) $user['active'] === 1 ? 'user.disable' : 'user.enable', 'user', (string) $id);
            if ((int) $user['active'] === 1) {
                \App\Security\AccountRecovery::notifyAdmin('disabled', (string) $user['username']);
            }
            Request::flash('ok', Lang::t('u.saved', 'Saved.'));
        } elseif ($action === 'limit') {
            \App\Config\Database::execute('UPDATE `users` SET `max_mailboxes` = ? WHERE `id` = ?', [max(0, min(50, Request::postInt('max_mailboxes', Users::DEFAULT_MAX_MAILBOXES))), $id]);
            Request::flash('ok', Lang::t('u.saved', 'Saved.'));
        } elseif ($action === 'rename') {
            if (Users::rename($id, (string) Request::post('username', ''))) {
                Audit::log('user.rename', 'user', (string) $id);
                Request::flash('ok', Lang::t('u.saved', 'Saved.'));
            } else {
                Request::flash('error', Lang::t('u.rename_failed', 'This user name is invalid or already taken.'));
            }
        } elseif ($action === 'delete') {
            if (Users::delete($id)) {
                Audit::log('user.delete', 'user', (string) $id);
                Request::flash('ok', Lang::t('u.deleted', 'User deleted.'));
            } else {
                Request::flash('error', Lang::t('x.mailbox_busy_delete', 'The mailbox is being processed right now. Please try again.'));
            }
        }
    }
    Request::redirect('users.php');
}

$invitation = $_SESSION['_invite'] ?? null;
unset($_SESSION['_invite']);

Page::render(Lang::t('u.users', 'Users'), Template::render('users', [
    'users'      => Users::all(),
    'invitation' => is_array($invitation) ? $invitation : null,
]));
