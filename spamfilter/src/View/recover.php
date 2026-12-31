<?php
/**
 * @var string $error
 * @var bool $sent
 */
use App\Security\Csrf;
use App\Support\Lang;
use App\Support\Template;
?>
<div class="login">
  <?php if ($error !== ''): ?>
    <div class="alert"><?= Template::e($error) ?></div>
  <?php endif; ?>
  <div class="card">
    <h2><?= Lang::t('u.lost_access', 'Lost access?') ?></h2>
    <?php if ($sent): ?>
      <p><?= Lang::t('u.recover_sent', 'If the account exists, has a confirmed email address and this kind of reset is possible for it, an email with a link is on its way. If nothing arrives, ask your administrator.') ?></p>
    <?php else: ?>
      <form method="post" action="recover.php">
        <?= Csrf::field() ?>
        <label for="username"><?= Lang::t('u.login_name', 'User name or email address') ?></label>
        <input type="text" id="username" name="username" maxlength="190" autocomplete="username" autocapitalize="none" required autofocus>
        <label for="purpose"><?= Lang::t('u.what_lost', 'What have you lost?') ?></label>
        <select id="purpose" name="purpose">
          <option value="password"><?= Lang::t('u.lost_password', 'Password') ?></option>
          <option value="factor"><?= Lang::t('u.lost_factor', 'Second factor') ?></option>
        </select>
        <p class="small"><?= Lang::t('u.recover_needs', 'For a new password you also need your authenticator app; to reset the second factor you need your password.') ?></p>
        <p><button type="submit"><?= Lang::t('u.send_link', 'Send link by email') ?></button></p>
      </form>
      <p class="small"><?= Lang::t('u.recover_passkey', 'With a passkey you do not need an email: sign in with it and set a new password on the Security page.') ?></p>
      <p class="small"><?= Lang::t('u.recover_both', 'Lost both? Then please ask your administrator.') ?></p>
    <?php endif; ?>
    <p class="small"><a href="login.php"><?= Lang::t('login_back_to_password', 'Back to password entry') ?></a></p>
  </div>

  <details style="margin-top: 16px;">
    <summary class="small" style="cursor: pointer;"><?= Lang::t('u.admin_emergency', 'Administrator: request emergency access') ?></summary>
    <div class="card">
      <?php if (\App\Security\Recovery::isCronOverdue()): ?>
        <div class="alert warn"><?= Lang::t('u.emergency_no_cron', 'Warning: the cron job has not run for more than 15 minutes. Without it the emergency email is not sent. Set it up or check it at your web host.') ?></div>
      <?php endif; ?>
      <form method="post" action="login.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="emergency">
        <p class="small"><?= Lang::t('login_emergency_info', 'Emergency access is unlocked after 20 minutes and sent to the stored address.') ?></p>
        <button type="submit" class="secondary"><?= Lang::t('login_emergency_button', 'Request emergency access') ?></button>
      </form>
    </div>
  </details>
</div>
