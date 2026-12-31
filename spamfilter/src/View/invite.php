<?php
/**
 * @var ?array<string,mixed> $user
 * @var string $token
 * @var string $purpose invite, password or factor
 * @var string $error
 */
use App\Security\Csrf;
use App\Security\Users;
use App\Support\Lang;
use App\Support\Template;
?>
<div class="login">
  <?php if ($error !== ''): ?>
    <div class="alert"><?= Template::e($error) ?></div>
  <?php endif; ?>
  <div class="card">
    <?php if ($user === null): ?>
      <p><?= Lang::t('u.link_invalid', 'This link is invalid, expired or already used. Please ask your administrator for a new one.') ?></p>
      <p class="small"><a href="login.php"><?= Lang::t('login_title', 'Login') ?></a></p>
    <?php else: ?>
      <h2><?= $purpose === 'factor' ? Lang::t('u.reset_factor_title', 'Reset second factor') : Lang::t('u.set_password', 'Set password') ?></h2>
      <p><?= sprintf(Lang::t('u.your_username', 'Your user name: %s'), '<strong>' . Template::e($user['username']) . '</strong>') ?></p>
      <form method="post" action="invite.php">
        <?= Csrf::field() ?>
        <input type="hidden" name="token" value="<?= Template::e($token) ?>">
        <?php if ($purpose === 'factor'): ?>
          <label for="password"><?= Lang::t('login_password_label', 'Password') ?></label>
          <input type="password" id="password" name="password" autocomplete="current-password" required autofocus>
          <p><button type="submit"><?= Lang::t('u.reset_factor_button', 'Reset and set up again') ?></button></p>
        <?php else: ?>
          <label for="password"><?= sprintf(Lang::t('u.new_password', 'New password (at least %d characters)'), Users::MIN_PASSWORD) ?></label>
          <input type="password" id="password" name="password" autocomplete="new-password" minlength="<?= Users::MIN_PASSWORD ?>" required autofocus>
          <label for="password_repeat"><?= Lang::t('u.repeat_password', 'Repeat password') ?></label>
          <input type="password" id="password_repeat" name="password_repeat" autocomplete="new-password" required>
          <?php if ($purpose === 'password'): ?>
            <label for="code"><?= Lang::t('u.code_or_recovery', 'Code from your authenticator app or a recovery code') ?></label>
            <input type="text" id="code" name="code" autocomplete="one-time-code" required>
          <?php endif; ?>
          <p><button type="submit"><?= Lang::t('u.save', 'Save') ?></button></p>
        <?php endif; ?>
      </form>
      <?php if ($purpose === 'invite'): ?>
        <p class="small"><?= (int) $user['reset_factor'] === 1 || $user['password_hash'] === ''
            ? Lang::t('u.next_second_factor', 'Afterwards you set up a second factor: an authenticator app or a passkey.')
            : Lang::t('u.next_sign_in', 'Your second factor stays; sign in as usual afterwards.') ?></p>
      <?php endif; ?>
    <?php endif; ?>
  </div>
</div>
