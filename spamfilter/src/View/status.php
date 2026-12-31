<?php
/**
 * @var array $platformSummary
 * @var array $extensions
 * @var ?array $testResults
 * @var array $mailboxes
 * @var array $sources
 * @var array $manifest
 * @var array $cleanupItems
 * @var array $cleanupRemaining
 * @var array $saStatus
 * @var ?array $keyCheck
 * @var string $heartbeatAgo
 * @var string $since30
 */
use App\Support\Lang;
use App\Support\Page;
use App\Support\Template;
use App\Security\Csrf;
?>
<h2><?= Lang::t('environment_check', 'Environment check') ?></h2>
<div class="card">
  <table>
    <tr><th><?= Lang::t('check_point', 'Check point') ?></th><th><?= Lang::t('state', 'State') ?></th><th><?= Lang::t('information', 'Information') ?></th></tr>
    <?php foreach ($platformSummary as $row): ?>
      <tr>
        <td><?= Template::e($row['name']) ?></td>
        <td><?= $row['ok'] ? Page::badge(Lang::t('ok_state', 'OK'), 'ok') : Page::badge(Lang::t('limitation', 'Limitation'), 'warn') ?></td>
        <td class="small"><?= Template::e($row['value'] . ' – ' . $row['note']) ?></td>
      </tr>
    <?php endforeach; ?>
  </table>
</div>

<h2><?= Lang::t('all_extensions', 'All loaded PHP extensions (raw)') ?></h2>
<div class="card">
  <p class="small"><?= sprintf(Lang::t('full_list_extensions', 'Full list of all modules currently loaded by PHP (%d in total):'), count($extensions)) ?></p>
  <div class="mono small" style="background:var(--subtle);padding:10px;border-radius:6px;word-break:break-all;">
    <?= Template::e(implode(', ', $extensions)) ?>
  </div>
</div>

<?php if ($testResults !== null): ?>
  <h2><?= Lang::t('self_test', 'Self-test') ?></h2>
  <div class="card">
    <table>
      <tr><th><?= Lang::t('check_point', 'Check point') ?></th><th><?= Lang::t('result', 'Result') ?></th><th><?= Lang::t('information', 'Information') ?></th></tr>
      <?php foreach ($testResults as $row): ?>
        <tr>
          <td><?= Template::e($row['name']) ?></td>
          <td><?= $row['ok'] ? Page::badge('OK', 'ok') : Page::badge(Lang::t('error_state', 'Error'), 'error') ?></td>
          <td class="small"><?= Template::e($row['info']) ?></td>
        </tr>
      <?php endforeach; ?>
    </table>
  </div>
<?php endif; ?>

<form method="post" action="status.php">
  <?= Csrf::field() ?>
  <input type="hidden" name="action" value="selftest">
  <p><button type="submit"><?= Lang::t('run_self_test', 'Run self-test') ?></button></p>
</form>

<?php if ($mailboxes !== []): ?>
  <h2><?= Lang::t('bayes_backends', 'Bayes backends and training') ?></h2>
  <div class="card">
    <p class="small"><?= Lang::t('training_info', 'Every message marked as spam or ham counts as a training mail. From 30 training mails, the Bayes filter works reliably; until then, heuristics and blacklists decide.') ?></p>
    <table>
      <tr>
        <th><?= Lang::t('mailbox', 'Mailbox') ?></th>
        <th><?= Lang::t('configured', 'Configured') ?></th>
        <th><?= Lang::t('active', 'Active') ?></th>
        <th><?= Lang::t('training_mails', 'Training mails') ?></th>
        <th><?= Lang::t('corrections', 'Corrections (Ham/Spam)') ?></th>
        <th><?= Lang::t('auto_detected_30', 'Automatically detected (30 days)') ?></th>
        <th><?= Lang::t('last_correction', 'Last correction') ?></th>
      </tr>
      <?php foreach ($mailboxes as $mailbox):
          $mailboxId = (int) $mailbox['id'];
          $backend = \App\Spam\BayesClassifier::resolve((string) $mailbox['bayes_backend'], $mailboxId);
          $trainedSpam = (int) $mailbox['trained_spam'];
          $trainedHam = (int) $mailbox['trained_ham'];
          $trained = $trainedSpam + $trainedHam;
          $configured = (string) $mailbox['bayes_backend'];
          $backendCell = Template::e($configured);
          if ($backend->name() !== $configured) {
              $backendCell .= '<br><span class="small">' . sprintf(Lang::t('configured_short', 'configured: %s – active: %s (fallback)'), Template::e($configured), Template::e($backend->name())) . '</span>';
          }
          $active = \App\Spam\BayesReadiness::isReady($trainedSpam, $trainedHam)
              ? Page::badge(Lang::t('active_badge', 'active'), 'ok')
              : Page::badge(sprintf(
                  Lang::t('training_missing', 'still needed: %d spam, %d ham'),
                  max(0, \App\Spam\BayesReadiness::MIN_PER_CLASS - $trainedSpam, \App\Spam\BayesReadiness::MIN_TOTAL - $trainedSpam - max($trainedHam, \App\Spam\BayesReadiness::MIN_PER_CLASS)),
                  max(0, \App\Spam\BayesReadiness::MIN_PER_CLASS - $trainedHam)
              ), 'warn');

          $summary = \App\Security\Access::trainingSummary($mailboxId, $since30);
          $correctionsSpam = $summary['spam'];
          $correctionsHam = $summary['ham'];
          $lastCorrection = $summary['last'];
          $autoDetected = $summary['detected'];
      ?>
        <tr>
          <td><?= Template::e($mailbox['name']) ?><br><span class="small"><?= Template::e($mailbox['owner'] ?? '') ?></span></td>
          <td class="small"><?= $backendCell ?></td>
          <td><?= $active ?></td>
          <td><?= $trainedSpam ?> Spam / <?= $trainedHam ?> Ham</td>
          <td><?= $correctionsHam ?> Ham / <?= $correctionsSpam ?> Spam</td>
          <td><?= $autoDetected ?></td>
          <td class="small"><?= Page::dateTime($lastCorrection) ?></td>
        </tr>
      <?php endforeach; ?>
    </table>
    <p class="small"><?= Lang::t('correction_info', 'Corrections occur when a message is marked as "Spam" or "Ham" in the "Mailboxes" menu.') ?></p>
  </div>
<?php endif; ?>

<h2><?= Lang::t('data_sources', 'Data sources') ?></h2>
<div class="card">
  <table>
    <tr><th><?= Lang::t('source', 'Source') ?></th><th><?= Lang::t('status', 'Status') ?></th><th><?= Lang::t('age', 'Age') ?></th><th><?= Lang::t('entries', 'Entries') ?></th></tr>
    <?php foreach ($sources as $name => $source):
        $enabled = \App\Config\Settings::getString('sources.' . $name . '.enabled', '') === '' ? (bool) $source['enabled'] : \App\Config\Settings::getBool('sources.' . $name . '.enabled');
        $age = \App\Blacklist\SourceLoader::age($name);
    ?>
      <tr>
        <td><?= Template::e($source['label']) ?></td>
        <td><?= $enabled ? Page::badge(Lang::t('active_badge', 'active'), 'ok') : Page::badge(Lang::t('off', 'off'), 'muted') ?></td>
        <td><?= $age === null ? '–' : Page::ago(time() - $age) ?></td>
        <td><?= (int) ($manifest[$name]['entries'] ?? 0) ?></td>
      </tr>
    <?php endforeach; ?>
  </table>
</div>

<h2 id="aufraeumen"><?= Lang::t('cleanup_checklist', 'Cleanup checklist') ?></h2>
<div class="card">
  <?php if ($cleanupRemaining === []): ?>
    <p><?= Page::badge(Lang::t('everything_cleaned', 'Everything cleaned up'), 'ok') ?> <span class="small"><?= Lang::t('cleanup_info', 'All files that should no longer be on the server after installation have been removed.') ?></span></p>
  <?php else: ?>
    <p><?= Page::badge(sprintf(Lang::t('remaining_files', '%d file(s) still there'), count($cleanupRemaining)), 'warn') ?> <span class="small"><?= Lang::t('cleanup_action_info', 'Delete individually in the "Action" column on the right – or remove via FTP.') ?></span></p>
  <?php endif; ?>
  <table>
    <tr><th><?= Lang::t('file_folder', 'File / Folder') ?></th><th><?= Lang::t('hint', 'Hint') ?></th><th><?= Lang::t('status', 'Status') ?></th><th><?= Lang::t('action', 'Action') ?></th></tr>
    <?php foreach ($cleanupItems as $item):
        $path = (string) $item['path'];
        $isDir = str_ends_with($path, '/');
        $action = '';
        if ($item['exists']) {
            $status = $item['must'] ? '<span class="badge error">'.Lang::t('still_there_delete', 'still there – delete').'</span>' : '<span class="badge muted">'.Lang::t('still_there_optional', 'still there (optional)').'</span>';
            $confirm = $isDir ? sprintf(Lang::t('delete_folder_confirm', 'Delete folder "%s" with all its contents?'), $path) : sprintf(Lang::t('delete_file_confirm', 'Delete file "%s" permanently?'), $path);
            $action = '<form method="post" action="status.php" style="margin:0" data-confirm="' . Template::e($confirm) . '">'
                . Csrf::field()
                . '<input type="hidden" name="action" value="cleanup_delete">'
                . '<input type="hidden" name="path" value="' . Template::e($path) . '">'
                . '<button type="submit" class="danger">'.Lang::t('delete_button', 'Delete').'</button></form>';
        } else {
            $status = '<span class="badge ok">'.Lang::t('removed', 'removed').'</span>';
        }
    ?>
      <tr>
        <td><?= $item['must'] ? '<strong>' . Template::e($path) . '</strong>' : Template::e($path) ?></td>
        <td class="small"><?= Template::e($item['hint']) ?></td>
        <td><?= $status ?></td>
        <td><?= $action ?></td>
      </tr>
    <?php endforeach; ?>
  </table>
  <p class="small"><?= Lang::t('do_not_delete', 'Do not delete: public/, src/, bin/, vendor/, config/local.php, config/installed.lock, storage/.') ?></p>
</div>

<h2><?= Lang::t('operation', 'Operation') ?></h2>
<div class="card">
  <table>
    <tr><td><?= Lang::t('last_cron_run', 'Last cron job run') ?></td><td><?= $heartbeatAgo ?></td></tr>
    <tr><td><?= Lang::t('admin_pass_set', 'Admin password set') ?></td><td><?= \App\Security\Auth::passwordSet() ? Page::badge(Lang::t('yes', 'yes'), 'ok') : Page::badge(Lang::t('no', 'no'), 'error') ?></td></tr>
    <tr><td><?= Lang::t('two_factor', 'Two-factor authentication') ?></td><td><?= \App\Security\Auth::hasSecondFactor(\App\Security\Auth::userId()) ? Page::badge(Lang::t('on', 'on'), 'ok') : Page::badge(Lang::t('off', 'off'), 'muted') ?></td></tr>
    <tr><td><?= Lang::t('encryption_key', 'Encryption key') ?></td><td><?= Page::badge(Lang::t('set', 'set'), 'ok') ?></td></tr>
  </table>
</div>

<h2 id="sa-regeln"><?= Lang::t('sa_rules', 'SpamAssassin rules') ?></h2>
<div class="card">
  <table>
    <tr><th><?= Lang::t('channel', 'Channel') ?></th><th><?= Lang::t('version_inst_online', 'Version (Inst/Online)') ?></th><th><?= Lang::t('rules_inst_online', 'Rules (Inst/Online)') ?></th><th><?= Lang::t('status', 'Status') ?></th><th><?= Lang::t('action', 'Action') ?></th></tr>
    <?php foreach ($saStatus as $channel):
        $name = $channel['name'] ?? 'unknown';
        $installedV = $channel['installedVersion'] ?? 0;
        $onlineV = $channel['onlineVersion'] ?? 0;
        $instRules = $channel['installedRuleCount'] ?? 0;
        $onlineRules = $channel['onlineRuleCount'] ?? 0;
        $isOk = (bool) ($channel['ok'] ?? false);
        $error = $channel['error'] ?? null;

        $versionBadge = ($installedV === $onlineV) ? Page::badge("$installedV", 'ok') : Page::badge("$installedV / $onlineV", 'warn');
        $ruleCount = "$instRules / $onlineRules";
        $statusBadge = $isOk ? Page::badge('OK', 'ok') : Page::badge(Lang::t('error_state', 'Error'), 'error') . '<div class="small">' . Template::e((string) $error) . '</div>';

        $action = '';
        if (!$isOk || $installedV < $onlineV) {
            $action = '<form method="post" action="status.php" style="margin:0" class="inline" data-confirm="' . Template::e(sprintf(Lang::t('x.really_start_manual_update_for_s', 'Really start manual update for %s?'), $name)) . '">'
                . Csrf::field()
                . '<input type="hidden" name="action" value="cron_run">'
                . '<input type="hidden" name="job" value="update-rules">'
                . '<button type="submit" class="secondary">'.Lang::t('update', 'Update').'</button></form>';
        }
    ?>
      <tr>
        <td><?= Template::e($name) ?></td>
        <td><?= $versionBadge ?></td>
        <td><?= $ruleCount ?></td>
        <td><?= $statusBadge ?></td>
        <td><?= $action ?></td>
      </tr>
    <?php endforeach; ?>
  </table>
</div>

<h2 id="sa-schluessel"><?= Lang::t('key_title', 'Signing key for rule updates') ?></h2>
<div class="card">
  <p class="small"><?= Lang::t('key_info', 'Every SpamAssassin rule archive is verified with this key. It rarely changes.') ?>
    <?= Template::e(\App\Spam\SA\RuleKey::URL) ?></p>
  <?php
  $keyStates = [
      'identical'   => [Lang::t('key_identical', 'Up to date'), 'ok'],
      'same_keys'   => [Lang::t('key_same', 'Same keys, file content differs (update optional)'), 'ok'],
      'new_subkey'  => [Lang::t('key_new_subkey', 'Update available: subkeys changed'), 'warn'],
      'missing'     => [Lang::t('key_missing', 'Key file is missing'), 'error'],
      'foreign'     => [Lang::t('key_foreign', 'Warning: unknown primary key'), 'error'],
      'unreachable' => [Lang::t('key_unreachable', 'The official key could not be retrieved.'), 'warn'],
  ];
  $keyState = (string) ($keyCheck['state'] ?? '');
  ?>
  <?php if (isset($keyStates[$keyState])): ?>
    <p><?= Page::badge($keyStates[$keyState][0], $keyStates[$keyState][1]) ?> <span class="small"><?= Page::dateTime((int) $keyCheck['at']) ?></span></p>
    <?php if ($keyCheck['fingerprints'] !== []): ?>
      <p class="small"><?= Lang::t('key_fingerprints', 'Fingerprints of the remote key') ?>:<br>
        <?php foreach ($keyCheck['fingerprints'] as $fingerprint): ?><span class="mono"><?= Template::e(implode(' ', str_split((string) $fingerprint, 4))) ?></span><br><?php endforeach; ?></p>
    <?php endif; ?>
  <?php endif; ?>
  <form method="post" action="status.php" class="inline">
    <?= Csrf::field() ?>
    <input type="hidden" name="action" value="key_check">
    <button type="submit" class="secondary"><?= Lang::t('key_check', 'Check for update') ?></button>
  </form>
  <?php if (in_array($keyState, ['same_keys', 'new_subkey', 'missing', 'foreign'], true)): ?>
    <form method="post" action="status.php" class="inline" data-confirm="<?= Template::e(Lang::t('key_replace_confirm', 'Replace the local key file?')) ?>">
      <?= Csrf::field() ?>
      <input type="hidden" name="action" value="key_replace">
      <input type="hidden" name="sha256" value="<?= Template::e((string) $keyCheck['sha256']) ?>">
      <?php if ($keyState === 'foreign'): ?>
        <label><input type="checkbox" name="confirm_foreign" value="1" required> <?= Lang::t('key_confirm_foreign', 'I have compared the fingerprints with an announcement of the SpamAssassin project.') ?></label>
      <?php endif; ?>
      <button type="submit" class="<?= $keyState === 'foreign' ? 'danger' : 'secondary' ?>"><?= Lang::t('key_replace', 'Replace key file') ?></button>
    </form>
  <?php endif; ?>
</div>

<h2 id="cronjobs"><?= Lang::t('cronjobs', 'Cron jobs') ?></h2>
<div class="card">
  <p class="small"><?= Lang::t('job_info_text', 'The jobs can be called via CLI or the web addresses in the settings.') ?></p>
  <table>
    <tr><th><?= Lang::t('job', 'Job') ?></th><th><?= Lang::t('description', 'Description') ?></th><th><?= Lang::t('last_run', 'Last run') ?></th><th><?= Lang::t('status', 'Status') ?></th><th><?= Lang::t('action', 'Action') ?></th></tr>
    <?php
    $jobs = [
        'cron' => ['Name' => Lang::t('job_main', 'Main run (spam check & mail fetch)'), 'interval' => 1800],
        'update-lists' => ['Name' => Lang::t('job_blacklist', 'Update blacklists'), 'interval' => 26 * 3600],
        'update-rules' => ['Name' => Lang::t('job_rules', 'Update SpamAssassin rules'), 'interval' => 26 * 3600],
        'daily-report' => ['Name' => Lang::t('job_report', 'Send daily report'), 'interval' => 26 * 3600],
        'maintenance' => ['Name' => Lang::t('job_maintenance', 'Maintenance & cleanup'), 'interval' => 8 * 86400],
    ];
    foreach ($jobs as $jobName => $jobInfo):
        $hbFile = \App\Config\Config::storage('heartbeat-' . $jobName . '.json');
        $hb = is_file($hbFile) ? json_decode((string) @file_get_contents($hbFile), true) : null;
        $timestamp = isset($hb['timestamp']) ? (int) $hb['timestamp'] : null;
        $age = $timestamp !== null ? time() - $timestamp : null;
        $state = Page::jobState($jobName, $age);
    ?>
      <tr>
        <td><strong><?= Template::e($jobName) ?></strong></td>
        <td><?= Template::e($jobInfo['Name']) ?></td>
        <td><?= $timestamp !== null ? Page::dateTime($timestamp) : '–' ?></td>
        <td><?= Page::badge($state === 'ok' ? 'OK' : ($state === 'warn' ? Lang::t('overdue', 'Overdue') : Lang::t('never', 'Never')), $state) ?></td>
        <td>
          <form method="post" action="status.php" style="margin:0">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="cron_run">
            <input type="hidden" name="job" value="<?= Template::e($jobName) ?>">
            <button type="submit" class="secondary"><?= Lang::t('run_now', 'Run now') ?></button>
          </form>
        </td>
      </tr>
    <?php endforeach; ?>
  </table>
</div>
