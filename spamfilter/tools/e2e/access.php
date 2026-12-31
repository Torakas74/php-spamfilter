<?php
declare(strict_types=1);
// Access protection: Bert calls every page and action with Anna's IDs.
// Nothing of Anna's may appear or change.
require '/app/tools/e2e/helpers.php';

use App\Config\Database as DB;
use App\Security\Crypto;
use App\Spam\RuleRepository;

$fail = 0;
function t(string $n, mixed $exp, mixed $act): void { global $fail; if ($exp === $act) { echo "  ok   $n\n"; } else { $fail++; echo "  FEHL $n: erwartet ".json_encode($exp).", erhalten ".json_encode($act)."\n"; } }

\App\Security\Auth::setPassword('ein-langes-testpasswort');
\App\Config\Settings::set('imap.driver', getenv('DRIVER') ?: 'native');
\App\Config\Settings::set('use_dnsbl', '0');
$anna = makeUser('anna', 'annas-langes-passwort');
$bert = makeUser('bert', 'berts-langes-passwort');

$spec = '{' . getenv('IMAP_HOST') . ':993/imap/ssl/novalidate-cert}';
$box = function (array $owner, string $name, string $marker) use ($spec): array {
    $login = $marker . time();
    $c = imap_open($spec . 'INBOX', $login, 'pass') or exit('IMAP ' . imap_last_error());
    imap_createmailbox($c, $spec . 'Spam');
    imap_append($c, $spec . 'INBOX', "From: <x@$marker.example>\r\nTo: <t@example.org>\r\nSubject: Betreff-$marker\r\nDate: " . date('r') . "\r\nContent-Type: text/plain\r\n\r\nInhalt-$marker\r\n");
    $id = DB::insert("INSERT INTO mailboxes (user_id, name, imap_host, imap_port, imap_username, imap_password_enc, imap_validate_cert, spam_folder, bayes_backend) VALUES (?, ?, ?, 993, ?, '', 0, 'Spam', 'custom')", [$owner['id'], $name, getenv('IMAP_HOST'), $login]);
    DB::execute('UPDATE mailboxes SET imap_password_enc = ? WHERE id = ?', [Crypto::encrypt('pass', "imap:$id"), $id]);
    DB::execute("INSERT INTO spam_log (mailbox_id, uid, subject, from_addr, action, reason) VALUES (?, 1, ?, ?, 'moved', 'Grund')", [$id, "Protokoll-$marker", "p@$marker.example"]);
    $uid = imap_uid($c, 1);
    imap_close($c);

    return ['id' => $id, 'uid' => $uid, 'login' => $login];
};
$a = $box($anna, 'Annas Postfach', 'geheimanna');
$b = $box($bert, 'Berts Postfach', 'bertsmarke');
$rule = static fn (string $scope, ?int $box, ?int $user, string $pattern): int => RuleRepository::create(['kind' => 'blacklist', 'pattern' => $pattern, 'field' => 'from_email', 'scope' => $scope, 'mailbox_id' => $box, 'user_id' => $user, 'points' => 5]);
$globalRule = $rule('global', null, null, 'globalregel.example');
$annaUserRule = $rule('user', null, $anna['id'], 'geheimanna-konto.example');
$annaBoxRule = $rule('mailbox', $a['id'], null, 'geheimanna-fach.example');

function use_global_smtp(): void {
    foreach (['host' => '', 'username' => 'filter', 'from_addr' => 'filter@example.org', 'password_enc' => Crypto::encrypt('global-geheim', 'smtp:global')] as $key => $value) {
        \App\Config\Settings::set("smtp.global.$key", $value);
    }
}
$server = proc_open('exec php -S 127.0.0.1:8080 -t /app/public', [1 => ['file', '/tmp/s.log', 'a'], 2 => ['file', '/tmp/s.log', 'a']], $pipes); sleep(1);
$seen = '';
function http(string $path, ?array $post = null): array {
    global $seen, $fail;
    $h = curl_init('http://127.0.0.1:8080/' . $path);
    curl_setopt_array($h, [CURLOPT_RETURNTRANSFER => true, CURLOPT_COOKIEJAR => '/tmp/jar', CURLOPT_COOKIEFILE => '/tmp/jar', CURLOPT_FOLLOWLOCATION => false]);
    if ($post !== null) { curl_setopt($h, CURLOPT_POSTFIELDS, http_build_query($post)); }
    $body = (string) curl_exec($h); curl_setopt($h, CURLOPT_COOKIELIST, 'FLUSH');
    preg_match('/name="_csrf" value="([a-f0-9]+)"/', $body, $m);
    if (preg_match('/(Warning|Fatal error|Notice|Deprecated):|Uncaught/', $body)) { $fail++; echo "  FEHL PHP-Meldung auf $path: " . substr(strip_tags($body), 0, 300) . "\n"; }
    $seen .= $body;
    return ['status' => curl_getinfo($h, CURLINFO_RESPONSE_CODE), 'body' => $body, 'csrf' => $m[1] ?? '', 'location' => basename((string) curl_getinfo($h, CURLINFO_REDIRECT_URL))];
}
/** POST with a valid token; then load the target page, so that messages are checked too. */
function post(string $path, array $data): array {
    $token = http('security.php')['csrf'];
    $r = http($path, $data + ['_csrf' => $token]);
    if ($r['location'] !== '') { http($r['location']); }
    return $r;
}
$snapshot = static fn (): array => [
    DB::fetchOne('SELECT name, imap_host, enabled, user_id, imap_password_enc, last_run_at, trained_spam, trained_ham FROM mailboxes WHERE id = ?', [$a['id']]),
    DB::fetchAll('SELECT * FROM rules WHERE id IN (?, ?, ?) ORDER BY id', [$globalRule, $annaUserRule, $annaBoxRule]),
    DB::fetchAll('SELECT action, subject FROM spam_log WHERE mailbox_id = ?', [$a['id']]),
    (int) DB::fetchValue('SELECT COUNT(*) FROM training_log WHERE mailbox_id = ?', [$a['id']]),
];
$annaMail = static function () use ($spec, $a): int { $c = imap_open($spec . 'INBOX', $a['login'], 'pass'); $n = imap_num_msg($c); imap_close($c); return $n; };

echo "== Eigenes geht ==\n";
signInAs('http', 'bert', 'berts-langes-passwort', $bert['secret']);
t('Eigene Nachricht sichtbar', true, str_contains(http("messages.php?mailbox={$b['id']}&uid={$b['uid']}")['body'], 'Inhalt-bertsmarke'));
t('Eigenes Protokoll', true, str_contains(http('log.php')['body'], 'Protokoll-bertsmarke'));
$own = http('mystatus.php')['body'];
t('Statusseite zeigt nur das eigene Postfach', [true, false], [str_contains($own, 'Berts Postfach'), str_contains($own, 'Annas Postfach')]);
t('Version und Copyright in der Fußzeile', [true, true], [str_contains($own, 'Spamfilter ' . \App\Support\Version::NUMBER), str_contains($own, 'Torakas')]);
$before = $snapshot();
$seen = '';

echo "== Lesen mit fremden IDs ==\n";
foreach (["messages.php?mailbox={$a['id']}", "messages.php?mailbox={$a['id']}&uid={$a['uid']}", "messages.php?mailbox={$a['id']}&uid={$a['uid']}&view=html",
    "train.php?mailbox={$a['id']}", "mailboxes.php?edit={$a['id']}", "mailboxes.php?mailbox={$a['id']}", "log.php?mailbox={$a['id']}", "log.php?mailbox={$a['id']}&days=90",
    'log.php?download=1&channel=cron', 'index.php', 'rules.php', 'mailboxes.php', 'log.php'] as $path) {
    $r = http($path);
    if ($r['location'] !== '') { http($r['location']); }
}
t('Nichts von Anna sichtbar', [false, false], [str_contains($seen, 'geheimanna'), str_contains($seen, 'Annas Postfach')]);
t('Globale Regel nicht änderbar angezeigt', false, str_contains(http('rules.php')['body'], 'globalregel'));
t('Kein Systemprotokoll für Benutzer', false, str_contains($seen, 'class="log"'));
$seen = '';

echo "== Aktionen mit fremden IDs ==\n";
post('index.php', ['action' => 'run', 'mailbox_id' => $a['id']]);
foreach (['mark_spam', 'mark_ham', 'move', 'delete'] as $action) {
    post("messages.php?mailbox={$a['id']}", ['action' => $action, 'uid' => $a['uid'], 'target_folder' => 'Spam', 'from_folder' => 'INBOX']);
    post("train.php?mailbox={$a['id']}", ['action' => $action, 'uid' => $a['uid'], 'from_folder' => 'INBOX']);
}
$form = ['action' => 'save', 'id' => $a['id'], 'name' => 'Gekapert', 'imap_host' => 'boese.example', 'imap_username' => 'x', 'imap_password' => 'y', 'user_id' => $bert['id']];
post('mailboxes.php', $form);
foreach (['toggle', 'delete', 'test_imap', 'test_smtp'] as $action) {
    post('mailboxes.php', ['action' => $action, 'id' => $a['id'], 'test_recipient' => 'x@example.org']);
}
post('mailboxes.php', ['action' => 'rule_save', 'rule_mailbox_id' => $a['id'], 'rule_scope' => 'mailbox', 'rule_kind' => 'whitelist', 'rule_pattern' => 'eingeschmuggelt.example']);
post('rules.php', ['action' => 'rule_save', 'rule_mailbox_id' => $a['id'], 'rule_scope' => 'mailbox', 'rule_kind' => 'whitelist', 'rule_pattern' => 'eingeschmuggelt.example']);
post('mailboxes.php', ['action' => 'rule_test', 'test_mailbox_id' => $a['id'], 'test_address' => 'x@geheimanna-fach.example']);
foreach ([$globalRule, $annaUserRule, $annaBoxRule] as $id) {
    post('rules.php', ['action' => 'rule_delete', 'rule_id' => $id]);
    post('mailboxes.php', ['action' => 'rule_delete', 'rule_id' => $id]);
    post('rules.php', ['action' => 'rule_save', 'rule_id' => $id, 'rule_scope' => 'user', 'rule_kind' => 'whitelist', 'rule_pattern' => 'umgeschrieben.example']);
}
t('Annas Postfach, Regeln und Protokoll unverändert', $before, $snapshot());
t('Annas Mail unberührt', 1, $annaMail());
t('Keine eingeschleuste Regel', 0, (int) DB::fetchValue("SELECT COUNT(*) FROM rules WHERE pattern IN ('eingeschmuggelt.example', 'umgeschrieben.example')"));
t('Nichts von Anna in den Antworten', false, str_contains($seen, 'geheimanna'));

echo "== Eigene Regeln und Limit ==\n";
post('rules.php', ['action' => 'rule_save', 'rule_scope' => 'global', 'rule_kind' => 'whitelist', 'rule_pattern' => 'berts.example']);
$own = DB::fetchOne("SELECT scope, user_id FROM rules WHERE pattern = 'berts.example'");
t('Benutzer kann keine globale Regel anlegen', ['user', $bert['id']], [$own['scope'], (int) $own['user_id']]);
$patterns = static fn (int $id): array => array_column(RuleRepository::forMailbox($id), 'pattern');
t('Kontoregel gilt nur für eigene Postfächer', [true, false], [in_array('berts.example', $patterns($b['id']), true), in_array('berts.example', $patterns($a['id']), true)]);
t('Globale Regel gilt für beide', [true, true], [in_array('globalregel.example', $patterns($a['id']), true), in_array('globalregel.example', $patterns($b['id']), true)]);
$new = ['action' => 'save', 'id' => 0, 'imap_host' => getenv('IMAP_HOST'), 'imap_username' => 'n', 'imap_password' => 'pass'];
post('mailboxes.php', $new + ['name' => 'Annas Postfach', 'user_id' => $anna['id']]);
t('Gleicher Name bei anderem Benutzer erlaubt, Besitzer ist der Anleger', $bert['id'], (int) DB::fetchValue('SELECT user_id FROM mailboxes WHERE name = ? AND id <> ?', ['Annas Postfach', $a['id']]));
DB::execute('UPDATE users SET max_mailboxes = 2 WHERE id = ?', [$bert['id']]);
post('mailboxes.php', $new + ['name' => 'Drittes']);
t('Postfach-Limit', 2, (int) DB::fetchValue('SELECT COUNT(*) FROM mailboxes WHERE user_id = ?', [$bert['id']]));

echo "== Zugangsdaten und Mailversand ==\n";
use_global_smtp();
$config = static fn (array $mailbox): array => \App\Report\DailyReport::smtpConfig($mailbox + ['id' => 1]);
$own = $config(['smtp_host' => 'smtp.fremd.example', 'smtp_port' => 465]);
t('Eigener Server erhält nie die globalen Zugangsdaten', ['', '', ''], [$own['username'], $own['password'], $own['from']]);
$shared = $config(['smtp_from_addr' => 'chef@example.org']);
t('Globaler Server: Absender nicht frei wählbar', ['filter@example.org', 'filter', 'global-geheim'], [$shared['from'], $shared['username'], $shared['password']]);

// Second server without permission for internal mail servers, with sending intercepted.
proc_terminate($server); proc_close($server);
@unlink('/tmp/mails');
$env = array_filter(getenv(), static fn (string $k): bool => $k !== 'ALLOW_PRIVATE_MAIL_HOSTS', ARRAY_FILTER_USE_KEY);
$server = proc_open(['php', '-d', 'sendmail_path=cat >> /tmp/mails', '-S', '127.0.0.1:8080', '-t', '/app/public'], [1 => ['file', '/tmp/s.log', 'a'], 2 => ['file', '/tmp/s.log', 'a']], $pipes, null, $env); sleep(1);
DB::execute('UPDATE users SET totp_last_step = 0');
signInAs('http', 'bert', 'berts-langes-passwort', $bert['secret']);
$save = ['action' => 'save', 'id' => $b['id'], 'name' => 'Berts Postfach', 'imap_username' => $b['login']];
$hostOf = static fn (): array => array_values(DB::fetchOne('SELECT imap_host, smtp_host FROM mailboxes WHERE id = ?', [$b['id']]));
$before = $hostOf();
post('mailboxes.php', $save + ['imap_host' => '127.0.0.1', 'imap_port' => 993]);
post('mailboxes.php', $save + ['imap_host' => '93.184.216.34', 'imap_port' => 22]);
post('mailboxes.php', $save + ['imap_host' => '93.184.216.34', 'imap_port' => 993, 'smtp_host' => '10.0.0.1', 'smtp_port' => 25]);
t('Interne Server und fremde Ports werden nicht gespeichert', $before, $hostOf());
$seen = '';
post('mailboxes.php', ['action' => 'test_imap', 'id' => $b['id']]);
http('mailboxes.php?edit=' . $b['id']);
t('Vorhandenes internes Postfach wird nicht verbunden', true, str_contains($seen, 'interne Adresse') || str_contains($seen, 'nicht auflösen'));

// sendmail_path only applies at start: the report runs in its own process.
$sendReport = static function (int $mailboxId): bool {
    $code = 'require "/app/src/bootstrap.php"; $box = App\\Config\\Database::fetchOne("SELECT * FROM mailboxes WHERE id = ?", [' . $mailboxId . ']);'
        . ' echo App\\Report\\DailyReport::send(["report_recipient" => "opfer@example.net"] + $box) ? "ja" : "nein";';

    return str_ends_with((string) shell_exec('php -d ' . escapeshellarg('sendmail_path=cat >> /tmp/mails') . ' -r ' . escapeshellarg($code)), 'ja');
};
$mails = static fn (): string => (string) @file_get_contents('/tmp/mails');
post('mailboxes.php', ['action' => 'test_smtp', 'id' => $b['id'], 'test_recipient' => 'opfer@example.net']);
t('Ohne bestätigte Adresse keine Testmail', '', $mails());
t('Ohne bestätigte Adresse kein Bericht', false, \App\Report\DailyReport::send(DB::fetchOne('SELECT * FROM mailboxes WHERE id = ?', [$b['id']])));
post('security.php', ['action' => 'email_send_code', 'email' => 'bert@example.org']);
preg_match('/(\d{8})/', (string) preg_replace('/^.*?\r?\n\r?\n/s', '', $mails()), $m);
post('security.php', ['action' => 'email_confirm', 'email_code' => '00000000']);
t('Falscher Code bestätigt nichts', null, \App\Security\Users::verifiedEmail($bert['id']));
post('security.php', ['action' => 'email_confirm', 'email_code' => $m[1] ?? '']);
t('Richtiger Code bestätigt', 'bert@example.org', \App\Security\Users::verifiedEmail($bert['id']));
@unlink('/tmp/mails');
post('mailboxes.php', ['action' => 'test_smtp', 'id' => $b['id'], 'test_recipient' => 'opfer@example.net']);
t('Testmail nur an die eigene Adresse', [true, false], [str_contains($mails(), 'bert@example.org'), str_contains($mails(), 'opfer@')]);
@unlink('/tmp/mails');
t('Bericht geht an die bestätigte Adresse', [true, true], [$sendReport($b['id']), str_contains($mails(), 'bert@example.org') && !str_contains($mails(), 'opfer@')]);
@unlink('/tmp/mails');
foreach (range(1, 5) as $i) { post('security.php', ['action' => 'email_send_code', 'email' => "dritte$i@example.net"]); }
t('Bestätigungsmails sind begrenzt', 2, preg_match_all('/^To: /m', $mails()));
t('Unbestätigte Eingabe ändert die Adresse nicht', 'bert@example.org', \App\Security\Users::verifiedEmail($bert['id']));

echo "== Zugang selbst wiederherstellen ==\n";
$reset = static function (): void { DB::execute('DELETE FROM login_attempts'); DB::execute('UPDATE users SET totp_last_step = 0'); @unlink('/tmp/mails'); };
$token = static fn (): string => preg_match('/token=([a-f0-9]{64})/', $mails(), $m) === 1 ? $m[1] : '';
$anon = static function (string $path, ?array $data = null): array {
    @unlink('/tmp/jar');
    $page = http($path);
    return $data === null ? $page : http(explode('?', $path)[0], $data + ['_csrf' => $page['csrf']]);
};
$recover = static function (string $name, string $purpose) use ($anon): string {
    return $anon('recover.php', ['username' => $name, 'purpose' => $purpose])['body'];
};
$user = static fn (): array => \App\Security\Users::find($bert['id']);
$code = static fn (): string => \App\Security\Totp::codeAt($bert['secret'], time());

$reset();
$answers = [$recover('niemand', 'password'), $recover('admin', 'password')];
t('Unbekannt und Admin: keine Mail', '', $mails());
$reset();
$answers[] = $recover('bert', 'password');
t('Antwort verrät nicht, ob es das Konto gibt', [true, true, true], array_map(static fn (string $b): bool => str_contains($b, 'unterwegs'), $answers));
$link = $token();
t('Link geht an die bestätigte Adresse mit der eingestellten Basis-URL', [true, true], [str_contains($mails(), 'To: bert@example.org'), str_contains($mails(), 'http://127.0.0.1:8080/invite.php?token=')]);
// Running session on another device
signInAs('http', 'bert', 'berts-langes-passwort', $bert['secret']);
copy('/tmp/jar', '/tmp/jar-other');
DB::execute('UPDATE users SET totp_last_step = 0');
$set = ['token' => $link, 'password' => 'neues-berts-passwort', 'password_repeat' => 'neues-berts-passwort'];
$anon("invite.php?token=$link", $set + ['code' => '000000']);
t('E-Mail allein setzt kein Passwort', true, password_verify('berts-langes-passwort', (string) $user()['password_hash']));
@unlink('/tmp/mails');
$r = $anon("invite.php?token=$link", $set + ['code' => $code()]);
t('Mit zweitem Faktor neues Passwort', [true, 'login.php'], [password_verify('neues-berts-passwort', (string) $user()['password_hash']), $r['location']]);
t('Hinweis per Mail', true, str_contains($mails(), 'To: bert@example.org'));
copy('/tmp/jar-other', '/tmp/jar');
t('Andere Sitzung ist beendet', 'login.php', http('security.php')['location']);
t('Link nur einmal', true, str_contains($anon("invite.php?token=$link")['body'], 'ungültig'));

$reset();
$recover('bert', 'factor');
$link = $token();
$anon("invite.php?token=$link", ['token' => $link, 'password' => 'falsches-passwort']);
t('E-Mail allein setzt keinen zweiten Faktor zurück', true, \App\Security\TwoFactor::isEnabled($bert['id']));
@unlink('/tmp/mails');
$r = $anon("invite.php?token=$link", ['token' => $link, 'password' => 'neues-berts-passwort']);
t('Mit Passwort zurückgesetzt, neue Einrichtung', [false, 'security.php'], [\App\Security\TwoFactor::isEnabled($bert['id']), $r['location']]);
t('Hinweis per Mail', true, str_contains($mails(), 'To: bert@example.org'));
$bert = makeUser('bert', 'neues-berts-passwort');

$reset();
foreach (range(1, 5) as $i) { $recover('bert', 'password'); }
t('Links je Konto begrenzt', 3, preg_match_all('/^To: /m', $mails()));

echo "== Admin verschickt den Link ==\n";
$reset();
signInAs('http', 'admin', 'ein-langes-testpasswort', (function (): string {
    $secret = \App\Security\Totp::generateSecret();
    DB::execute("UPDATE users SET totp_enabled = 1, totp_secret_enc = ?, totp_last_step = 0 WHERE role = 'admin'", [Crypto::encrypt($secret, 'totp')]);
    return $secret;
})());
$seen = '';
post('users.php', ['action' => 'mail', 'user_id' => $bert['id'], 'reset_factor' => '1']);
http('users.php');
$link = $token();
t('Link per Mail, nicht in der Oberfläche', [64, false], [strlen($link), str_contains($seen, $link)]);
t('Zweiter Faktor gilt bis zum Einlösen', true, \App\Security\TwoFactor::isEnabled($bert['id']));
$r = $anon("invite.php?token=$link", ['token' => $link, 'password' => 'drittes-berts-passwort', 'password_repeat' => 'drittes-berts-passwort']);
t('Beides verloren: Admin-Link genügt', [false, 'security.php'], [\App\Security\TwoFactor::isEnabled($bert['id']), $r['location']]);
$carl = \App\Security\Users::create('carl', 'carl@example.org');
\App\Security\Users::deleteTokens($carl);
$reset();
$link = \App\Security\Users::createToken($carl, 'invite', false, 'carl@example.org');
$anon("invite.php?token=$link", ['token' => $link, 'password' => 'carls-langes-passwort', 'password_repeat' => 'carls-langes-passwort']);
t('Einladung per Mail bestätigt die Adresse', 'carl@example.org', \App\Security\Users::verifiedEmail($carl));
$bert = makeUser('bert', 'drittes-berts-passwort');
$reset();

echo "== Sperren ==\n";
$reset();
\App\Config\Settings::set('admin.email', 'chef@example.org');
\App\Config\Settings::set('admin.email_verified_at', date('c'));
// Distributed guessing: nine failed attempts from other addresses, the tenth arrives.
$account = 'u:' . substr(sha1(\App\Security\Users::normalizeName('carl')), 0, 30);
for ($i = 0; $i < 9; $i++) { \App\Security\RateLimiter::record('login_account', $account, false); }
http('logout.php');
$anon('login.php', ['action' => 'login', 'username' => 'carl', 'password' => 'falsch-falsch-falsch']);
sleep(1);
t('Fehlversuche: Meldung an Admin und Benutzer', [2, true, true], [preg_match_all('/^To: /m', $mails()), str_contains($mails(), 'To: chef@example.org'), str_contains($mails(), 'To: carl@example.org')]);
$anon('login.php', ['action' => 'login', 'username' => 'carl', 'password' => 'falsch-falsch-falsch']);
sleep(1);
t('Nur eine Meldung', 2, preg_match_all('/^To: /m', $mails()));
// Fast-forward time: the block expires, the account is locked again.
$relock = static function (int $hours) use ($account, $anon, $mails): int {
    DB::execute("DELETE FROM login_attempts WHERE action <> 'lock_notice'");
    DB::execute("UPDATE login_attempts SET attempted_at = ? WHERE action = 'lock_notice'", [date('Y-m-d H:i:s', time() - $hours * 3600)]);
    for ($i = 0; $i < 9; $i++) { \App\Security\RateLimiter::record('login_account', $account, false); }
    $anon('login.php', ['action' => 'login', 'username' => 'carl', 'password' => 'falsch-falsch-falsch']);
    sleep(1);
    return (int) preg_match_all('/^To: /m', $mails());
};
t('Erneute Sperre am selben Tag: keine weitere Meldung', 2, $relock(23));
t('Nach 24 Stunden wieder eine Meldung', 4, $relock(25));
// A single attacker only gets up to the limit per address; that is reported too.
$reset();
foreach (range(1, 7) as $i) { $anon('login.php', ['action' => 'login', 'username' => 'carl', 'password' => 'falsch-falsch-falsch']); }
sleep(1);
t('Fünf Versuche von einer Adresse: eine Meldung je Empfänger', 2, preg_match_all('/^To: /m', $mails()));
$reset();
$anon('login.php', ['action' => 'login', 'username' => 'bert', 'password' => 'drittes-berts-passwort']);
foreach (range(1, 5) as $i) { $page = http('login.php'); http('login.php', ['action' => 'totp', 'code' => '000000', '_csrf' => $page['csrf']]); }
sleep(1);
t('Richtiges Passwort, falscher Code: beide gewarnt', [2, true, true], [preg_match_all('/^To: /m', $mails()), str_contains($mails(), 'To: bert@example.org'), str_contains($mails(), 'To: chef@example.org')]);
$active = static fn (): array => array_map('intval', array_column(DB::fetchAll('SELECT id FROM mailboxes WHERE ' . \App\Security\Users::ACTIVE_OWNER_SQL), 'id'));
\App\Security\Users::setActive($bert['id'], false);
t('Postfächer gesperrter Benutzer ruhen', [false, true], [in_array((int) $b['id'], $active(), true), in_array((int) $a['id'], $active(), true)]);
\App\Config\Settings::set('schedule.auto', '0');
DB::execute('UPDATE mailboxes SET last_run_at = NULL');
\App\Cron\JobRunner::run('cron');
$ran = static fn (int $id): bool => DB::fetchValue('SELECT last_run_at FROM mailboxes WHERE id = ?', [$id]) !== null;
t('Cronjob überspringt das Postfach des Gesperrten', [true, false], [$ran((int) $a['id']), $ran((int) $b['id'])]);
\App\Security\Users::setActive($bert['id'], true);
t('Nach dem Entsperren wieder dabei', true, in_array((int) $b['id'], $active(), true));
$reset();

echo "== Eigene Einstellungen ==\n";
$reset();
http('logout.php');
signInAs('http', 'bert', 'drittes-berts-passwort', $bert['secret']);
\App\Config\Settings::setArray('heuristic.keywords', ['vorgabewort']);
$prefs = static fn (array $data): array => post('preferences.php', $data + ['keywords' => 'vorgabewort', 'shorteners' => implode("\n", \App\Config\Settings::getArray('heuristic.shorteners')), 'suspicious_mailers' => implode("\n", \App\Config\Settings::getArray('heuristic.suspicious_mailers')), 'phishing_categories' => \App\Config\UserSettings::formatCategories(\App\Config\Settings::getArray('heuristic.phishing_categories'))]);
$prefs([]);
t('Unverändert gespeichert: keine Abweichung', [], \App\Config\UserSettings::all($bert['id']));
$prefs(['keywords' => "bertwort\nzweites", 'sa_required_score' => '7,5', 'sa_enabled' => '1', 'mailview_show_target' => 'unsinn']);
t('Abweichungen gespeichert', ['heuristic.keywords' => '["bertwort","zweites"]', 'sa.enabled' => '1', 'sa.required_score' => '7.5'], array_intersect_key(\App\Config\UserSettings::all($bert['id']), ['heuristic.keywords' => 1, 'sa.enabled' => 1, 'sa.required_score' => 1, 'mailview.show_target' => 1]));
$read = static fn (int $id): array => \App\Config\UserSettings::runAs($id, static fn (): array => [\App\Config\Settings::getArray('heuristic.keywords'), \App\Config\Settings::getFloat('sa.required_score', 5.0)]);
t('Gilt nur für diesen Benutzer', [[['bertwort', 'zweites'], 7.5], [['vorgabewort'], 5.0], ['vorgabewort']], [$read($bert['id']), $read($anna['id']), \App\Config\Settings::getArray('heuristic.keywords')]);
http('index.php?lang=en');
t('Sprache wird je Benutzer gemerkt, global bleibt', ['en', 'de'], [\App\Config\UserSettings::all($bert['id'])['app_locale'] ?? '', \App\Support\Lang::systemLocale()]);
t('Sprache des Besitzers beim Verarbeiten', ['en', 'de'], [\App\Config\UserSettings::runAs($bert['id'], static fn (): string => \App\Support\Lang::current()), \App\Support\Lang::current()]);
$prefs(['action' => 'reset']);
t('Zurücksetzen lässt die Sprache stehen', ['app_locale' => 'en'], \App\Config\UserSettings::all($bert['id']));
\App\Config\UserSettings::set($bert['id'], 'app_locale', null);
t('Fremde Schlüssel werden nicht gespeichert', [], (static function () use ($bert): array { \App\Config\UserSettings::set($bert['id'], 'smtp.global.host', 'x'); return \App\Config\UserSettings::all($bert['id']); })());
$reset();

echo "== Neues Gerät ==\n";
$reset();
http('logout.php');
$count = static fn (): int => (int) preg_match_all('/^To: bert@example.org/m', $mails());
$login = static function () use ($bert, $reset): void { $reset(); signInAs('http', 'bert', 'drittes-berts-passwort', $bert['secret']); sleep(1); };
@unlink('/tmp/jar');
$login();
t('Unbekanntes Gerät wird gemeldet', [1, true], [$count(), str_contains($mails(), '/ ?')]);
http('logout.php');
$login();
t('Bekanntes Gerät nicht', 0, $count());
post('security.php', ['action' => 'save_notices']);
t('Meldung abschaltbar', '0', \App\Config\UserSettings::all($bert['id'])['notify.new_device'] ?? '1');
http('logout.php');
@unlink('/tmp/jar');
$login();
t('Abgeschaltet: neues Gerät ohne Mail', 0, $count());
post('security.php', ['action' => 'save_notices', 'notify_new_device' => '1']);
http('logout.php');
@unlink('/tmp/jar');
$login();
t('Wieder eingeschaltet', 1, $count());
t('Kein roher User-Agent in der Mail', 'Firefox / Linux', \App\Security\KnownDevice::describe('Mozilla/5.0 (X11; Linux) Firefox/1 +http://boese.example'));
http('logout.php');

echo "== Cronjob mit Zeitbudget ==\n";
\App\Config\Settings::set('cron.time_budget', '0.001');
\App\Config\Settings::set('schedule.auto', '0');
DB::execute('UPDATE mailboxes SET enabled = 0 WHERE id NOT IN (?, ?)', [$a['id'], $b['id']]);
DB::execute('UPDATE mailboxes SET last_run_at = ? WHERE id = ?', ['2020-01-02 00:00:00', $a['id']]);
DB::execute('UPDATE mailboxes SET last_run_at = ? WHERE id = ?', ['2020-01-01 00:00:00', $b['id']]);
$last = static fn (int $id): string => (string) DB::fetchValue('SELECT last_run_at FROM mailboxes WHERE id = ?', [$id]);
\App\Cron\JobRunner::run('cron');
t('Zuerst das am längsten wartende, das andere wartet', [true, true], [$last((int) $b['id']) > '2021', $last((int) $a['id']) === '2020-01-02 00:00:00']);
\App\Cron\JobRunner::run('cron');
t('Im nächsten Lauf ist das andere dran', true, $last((int) $a['id']) > '2021');
\App\Config\Settings::set('cron.time_budget', '240');
$reset();
$c = imap_open($spec . 'INBOX', $b['login'], 'pass');
foreach ([1, 2, 3] as $n) { imap_append($c, $spec . 'INBOX', "From: freund@example.org\r\nTo: bert@example.org\r\nSubject: Anteil $n\r\nMessage-ID: <anteil$n@example.org>\r\n\r\nHallo $n\r\n"); }
imap_close($c);
$run = static function (array $options) use ($b): int {
    $r = \App\Spam\MailboxRunner::run(DB::fetchOne('SELECT * FROM mailboxes WHERE id = ?', [$b['id']]), $options);
    return $r['kept'] + $r['moved'] + $r['skipped'] + $r['observed'];
};
t('Abgelaufener Zeitanteil: genau eine Mail, danach der Rest', [1, 2, 0], [$run(['deadline' => microtime(true)]), $run([]), $run([])]);

$held = fopen(\App\Config\Config::storage('locks') . '/mb_' . $b['id'] . '.lock', 'c');
flock($held, LOCK_EX);
DB::execute('UPDATE mailboxes SET last_run_at = NULL WHERE id = ?', [$b['id']]);
t('Gesperrtes Postfach wird nicht doppelt verarbeitet', ['busy', null], [\App\Spam\MailboxRunner::run(DB::fetchOne('SELECT * FROM mailboxes WHERE id = ?', [$b['id']]))['status'], DB::fetchValue('SELECT last_run_at FROM mailboxes WHERE id = ?', [$b['id']])]);
flock($held, LOCK_UN);
t('Nach Freigabe läuft es wieder', 'ok', \App\Spam\MailboxRunner::run(DB::fetchOne('SELECT * FROM mailboxes WHERE id = ?', [$b['id']]))['status']);

echo "== Anmeldung per E-Mail-Adresse ==\n";
$reset();
http('logout.php');
$find = static fn (string $login): ?string => \App\Security\Users::findByLogin($login)['username'] ?? null;
t('Bestätigte Adresse findet das Konto, Schreibweise egal', 'bert', $find(' Bert@Example.org '));
$dora = \App\Security\Users::create('dora', 'dora@example.org');
t('Unbestätigte Adresse nicht', null, $find('dora@example.org'));
\App\Security\Users::setVerifiedEmail($dora, 'bert@example.org');
t('Doppelt vergebene Adresse nicht', null, $find('bert@example.org'));
\App\Security\Users::delete($dora);
@unlink('/tmp/jar');
$p = http('login.php');
$r = http('login.php', ['_csrf' => $p['csrf'], 'action' => 'login', 'username' => 'bert@example.org', 'password' => 'drittes-berts-passwort']);
t('Passwort mit Adresse führt zum zweiten Faktor', true, str_contains($r['body'], 'name="code"'));
$reset();

echo "== Admin sieht keine Mails ==\n";
http('logout.php');
$secret = \App\Security\Totp::generateSecret();
DB::execute("UPDATE users SET totp_enabled = 1, totp_secret_enc = ?, totp_last_step = 0 WHERE role = 'admin'", [Crypto::encrypt($secret, 'totp')]);
signInAs('http', 'admin', 'ein-langes-testpasswort', $secret);
$seen = '';
foreach (['messages', 'mailboxes', 'train'] as $name) {
    t("$name.php für Admin gesperrt", 'users.php', http("$name.php?mailbox={$a['id']}&edit={$a['id']}&uid={$a['uid']}")['location']);
}
foreach (['index', 'rules', 'status', 'settings', 'users', 'log.php?mailbox=' . $a['id']] as $name) {
    http(str_contains($name, '.') ? $name : "$name.php");
}
// The system log names addresses (limit in the concept); not subjects and processing log.
t('Kein Verarbeitungsprotokoll und keine Betreffzeilen', [false, false], [str_contains($seen, 'Protokoll-geheimanna'), str_contains($seen, 'Betreff-geheimanna')]);
t('Keine Regeln der Benutzer', false, str_contains(http('rules.php')['body'], 'geheimanna-konto'));
post('rules.php', ['action' => 'rule_delete', 'rule_id' => $annaUserRule]);
t('Admin löscht keine Benutzerregel', true, RuleRepository::find($annaUserRule) !== null);

echo "== Konto löschen ==\n";
$bertRows = (int) DB::fetchValue('SELECT COUNT(*) FROM spam_log WHERE mailbox_id = ?', [$b['id']]);
post('users.php', ['action' => 'delete', 'user_id' => $anna['id']]);
$count = static fn (string $sql, int $id): int => (int) DB::fetchValue($sql, [$id]);
t('Postfach, Protokoll und Regeln weg', [0, 0, 0], [
    $count('SELECT COUNT(*) FROM mailboxes WHERE user_id = ?', $anna['id']),
    $count('SELECT COUNT(*) FROM spam_log WHERE mailbox_id = ?', $a['id']),
    $count("SELECT COUNT(*) FROM rules WHERE scope = 'user' AND user_id = ?", $anna['id']) + $count('SELECT COUNT(*) FROM rules WHERE mailbox_id = ?', $a['id']),
]);
t('Bert unberührt', $bertRows, $count('SELECT COUNT(*) FROM spam_log WHERE mailbox_id = ?', $b['id']));
proc_terminate($server);

echo $fail === 0 ? "ALLES BESTANDEN\n" : "$fail FEHLGESCHLAGEN\n";
exit($fail === 0 ? 0 : 1);
