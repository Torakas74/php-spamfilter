<?php
/**
 * @var string $error
 * @var string $step
 * @var string $emergencyToken
 * @var string $username
 */
use App\Support\Lang;
use App\Support\Template;
use App\Security\Csrf;
use App\Security\Passkey;
?>
<div class="login">
  <?php if ($error !== ''): ?>
    <div class="alert"><?= Template::e($error) ?></div>
  <?php endif; ?>
  <div class="card">
    <h2><?= Lang::t('login_title', 'Login') ?></h2>
    <?php if ($step === 'emergency'): ?>
      <p><?= Lang::t('login_emergency_password', 'Emergency access: please enter your password to confirm.') ?></p>
      <form method="post" action="login.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="emergency_login">
        <input type="hidden" name="emergency" value="<?= Template::e($emergencyToken) ?>">
        <label for="password"><?= Lang::t('login_password_label', 'Password') ?></label>
        <input type="password" id="password" name="password" autocomplete="current-password" autofocus>
        <p><button type="submit"><?= Lang::t('login_submit', 'Log in') ?></button></p>
      </form>
    <?php elseif ($step === 'passkey'): ?>
      <p><?= Lang::t('u.passkey_required', 'This account is secured with a passkey. Please sign in with it.') ?></p>
      <input type="hidden" id="username" value="<?= Template::e($username) ?>">
      <div class="passkey-login" data-passkey-login data-passkey-endpoint="passkey.php" data-passkey-csrf="<?= Template::e(Csrf::token()) ?>">
        <p><button type="button" data-passkey-login-button><?= Lang::t('login_passkey_button', 'Log in with passkey') ?></button></p>
        <p class="small" data-passkey-status role="status"></p>
      </div>
      <p class="small"><a href="login.php"><?= Lang::t('login_back_to_password', 'Back to password entry') ?></a></p>
    <?php elseif ($step === 'totp'): ?>
      <p><?= Lang::t('login_totp_info', 'Please enter the code from your authenticator app (alternatively a recovery code).') ?></p>
      <form method="post" action="login.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="totp">
        <label for="code"><?= Lang::t('login_code_label', 'Confirmation code') ?></label>
        <input type="text" id="code" name="code" inputmode="numeric" autocomplete="one-time-code" autofocus>
        <p><button type="submit"><?= Lang::t('login_submit', 'Log in') ?></button></p>
      </form>
      <p class="small"><a href="login.php"><?= Lang::t('login_back_to_password', 'Back to password entry') ?></a> · <a href="recover.php"><?= Lang::t('u.lost_access', 'Lost access?') ?></a></p>
    <?php else: ?>
      <form method="post" action="login.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="action" value="login">
        <label for="username"><?= Lang::t('u.login_name', 'User name or email address') ?></label>
        <input type="text" id="username" name="username" value="<?= Template::e($username) ?>" autocomplete="username" autocapitalize="none" autofocus>
        <label for="password"><?= Lang::t('login_password_label', 'Password') ?></label>
        <input type="password" id="password" name="password" autocomplete="current-password">
        <p><button type="submit"><?= Lang::t('login_submit', 'Log in') ?></button></p>
      </form>

      <?php if (Passkey::isAvailable() && Passkey::hasCredentials()): ?>
        <div class="passkey-login" data-passkey-login data-passkey-endpoint="passkey.php" data-passkey-csrf="<?= Template::e(Csrf::token()) ?>">
          <p class="small"><?= Lang::t('login_passkey_info', 'Or log in with a registered passkey:') ?></p>
          <p><button type="button" class="secondary" data-passkey-login-button><?= Lang::t('login_passkey_button', 'Log in with passkey') ?></button></p>
          <p class="small" data-passkey-status role="status"></p>
        </div>
      <?php endif; ?>

      <p class="small" style="margin-top: 16px;"><a href="recover.php"><?= Lang::t('u.lost_access', 'Lost access?') ?></a></p>
    <?php endif; ?>
  </div>
</div>
