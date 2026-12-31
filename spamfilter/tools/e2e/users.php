<?php
declare(strict_types=1);
// Users and sign-in: takeover of the previous admin, invitation, mandatory second
// factor, separation of rights, locking and deleting.
require '/app/src/bootstrap.php';

use App\Config\Database as DB;
use App\Config\Settings;
use App\Security\Crypto;
use App\Security\Totp;
use App\Security\TwoFactor;
use App\Security\Users;
use App\Support\Migration;

$fail = 0;
function t(string $n, mixed $exp, mixed $act): void { global $fail; if ($exp === $act) { echo "  ok   $n\n"; } else { $fail++; echo "  FEHL $n: erwartet ".json_encode($exp).", erhalten ".json_encode($act)."\n"; } }

echo "== Übernahme einer bestehenden Installation ==\n";
// Drop all tables and build the state from before multi-user operation.
$sqlite = getenv('DB_DRIVER') === 'sqlite';
DB::pdo()->exec($sqlite ? 'PRAGMA foreign_keys = OFF' : 'SET FOREIGN_KEY_CHECKS = 0');
foreach (DB::tables('') as $table) { if (!str_starts_with($table, 'sqlite_')) { DB::pdo()->exec("DROP TABLE `$table`"); } }
$legacy = (string) file_get_contents('/app/tools/e2e/legacy-schema.sql');
$statements = $sqlite ? \App\Support\SqliteSchema::statements($legacy)
    : array_filter(array_map('trim', preg_split('/;[ \t]*(?=\r?\n|$)/', (string) preg_replace('/(^|[ \t])--([ \t].*)?$/m', '', $legacy))));
foreach ($statements as $statement) { DB::pdo()->exec($statement); }
DB::pdo()->exec($sqlite ? 'PRAGMA foreign_keys = ON' : 'SET FOREIGN_KEY_CHECKS = 1');
if ($sqlite) { DB::pdo()->exec('PRAGMA user_version = 0'); }

$secret = Totp::generateSecret();
Settings::set('admin_password_hash', password_hash('altes-admin-passwort', PASSWORD_ARGON2ID));
Settings::set('admin.email', 'admin@example.org');
Settings::set('totp.enabled', true);
Settings::set('totp.secret_enc', Crypto::encrypt($secret, 'totp'));
Settings::set('multiuser.mailboxes_adopted', false);
DB::execute('INSERT INTO totp_recovery_codes (code_hash) VALUES (?)', [hash('sha256', 'AAAA-BBBB')]);
$box = DB::insert("INSERT INTO mailboxes (name, imap_host, imap_username, imap_password_enc) VALUES ('Alt', 'imap.example.org', 'a', 'x')");
DB::execute("INSERT INTO spam_log (mailbox_id, uid) VALUES (?, 1)", [$box]);
DB::execute("INSERT INTO bayes_tokens (mailbox_id, token, spam_count) VALUES (?, 'wort', 3)", [$box]);
DB::execute("INSERT INTO rules (kind, pattern, scope, mailbox_id) VALUES ('blacklist', 'a.example', 'mailbox', ?)", [$box]);

Migration::runAll();
$admin = Users::admin();
t('Admin übernommen', 'admin', $admin['username'] ?? null);
t('Passwort bleibt gültig', true, password_verify('altes-admin-passwort', (string) ($admin['password_hash'] ?? '')));
t('2FA bleibt aktiv', true, TwoFactor::isEnabled((int) $admin['id']));
t('Wiederherstellungscode gehört dem Admin', (int) $admin['id'], (int) DB::fetchValue('SELECT user_id FROM totp_recovery_codes'));
t('Alte Einstellungen entfernt', ['', ''], [Settings::getString('admin_password_hash', ''), Settings::getString('totp.secret_enc', '')]);
t('Adresse für den Notfallzugang bleibt', 'admin@example.org', Settings::getString('admin.email', ''));
$owner = (int) (Users::findByName('benutzer')['id'] ?? 0);
t('Postfach gehört dem neuen Benutzer', [true, $owner], [$owner > 0, (int) DB::fetchValue('SELECT user_id FROM mailboxes WHERE id = ?', [$box])]);
$dependent = static fn (): array => array_map(static fn (string $table): int => (int) DB::fetchValue("SELECT COUNT(*) FROM `$table`"), ['spam_log', 'bayes_tokens', 'rules']);
t('Protokoll, Lerndaten und Regeln erhalten', [1, 1, 1], $dependent());
$insert = static function (int $user) : bool {
    try { DB::execute("INSERT INTO mailboxes (user_id, name, imap_host, imap_username, imap_password_enc) VALUES (?, 'Alt', 'h', 'u', 'x')", [$user]); return true; } catch (\Throwable) { return false; }
};
t('Name je Benutzer eindeutig', [false, true], [$insert($owner), $insert($owner + 100)]);
Migration::runAll();
t('Zweiter Lauf ändert nichts', 2, (int) DB::fetchValue('SELECT COUNT(*) FROM users'));
DB::execute('DELETE FROM mailboxes');
t('Fremdschlüssel wirken weiter', [0, 0, 0], $dependent());

$server = proc_open('exec php -S 127.0.0.1:8080 -t /app/public', [1 => ['file', '/tmp/s.log', 'a'], 2 => ['file', '/tmp/s.log', 'a']], $pipes); sleep(1);
function http(string $who, string $path, ?array $post = null): array {
    $h = curl_init('http://127.0.0.1:8080/' . $path);
    curl_setopt_array($h, [CURLOPT_RETURNTRANSFER => true, CURLOPT_COOKIEJAR => "/tmp/jar-$who", CURLOPT_COOKIEFILE => "/tmp/jar-$who"]);
    if ($post !== null) {
        preg_match('/name="_csrf" value="([a-f0-9]+)"/', http($who, $post['_page'] ?? $path)['body'], $m);
        unset($post['_page']);
        curl_setopt($h, CURLOPT_POSTFIELDS, http_build_query($post + ['_csrf' => $m[1] ?? '']));
    }
    $body = (string) curl_exec($h); curl_setopt($h, CURLOPT_COOKIELIST, 'FLUSH');
    if (preg_match('/(Warning|Fatal error|Notice|Deprecated):|Uncaught/', $body)) { global $fail; $fail++; echo "  FEHL PHP-Meldung auf $path: " . substr(strip_tags($body), 0, 300) . "\n"; }
    return ['status' => curl_getinfo($h, CURLINFO_RESPONSE_CODE), 'body' => $body, 'location' => (string) curl_getinfo($h, CURLINFO_REDIRECT_URL)];
}
$to = static fn (array $r): string => basename((string) parse_url($r['location'], PHP_URL_PATH));
$signIn = static function (string $who, string $name, string $password, string $secret = '') use ($to): array {
    $r = http($who, 'login.php', ['action' => 'login', 'username' => $name, 'password' => $password]);
    if ($secret !== '' && str_contains($r['body'], 'name="code"')) {
        DB::execute('UPDATE users SET totp_last_step = 0');
        $r = http($who, 'login.php', ['_page' => 'login.php', 'action' => 'totp', 'code' => Totp::codeAt($secret, time())]);
    }
    return $r;
};

echo "== Anmeldung ==\n";
t('Falscher Name abgewiesen', true, str_contains($signIn('a', 'nobody', 'altes-admin-passwort')['body'], 'Benutzername oder Passwort'));
t('Admin mit 2FA angemeldet', 'index.php', $to($signIn('a', 'Admin', 'altes-admin-passwort', $secret)));
t('Admin sieht Benutzerverwaltung', 200, http('a', 'users.php')['status']);

echo "== Einladung ==\n";
$r = http('a', 'users.php', ['action' => 'create', 'username' => 'erika', 'email' => '']);
$page = http('a', 'users.php')['body'];
preg_match('/invite\.php\?token=([a-f0-9]{64})/', $page, $m);
$token = $m[1] ?? '';
t('Link wird angezeigt', 64, strlen($token));
t('Link nur einmal angezeigt', false, str_contains(http('a', 'users.php')['body'], $token));
t('Nur der Hash gespeichert', 0, (int) DB::fetchValue('SELECT COUNT(*) FROM user_tokens WHERE token_hash = ?', [$token]));
t('Vor dem Passwort keine Anmeldung', true, str_contains($signIn('b', 'erika', '')['body'], 'Benutzername oder Passwort'));
$short = http('b', "invite.php?token=$token", ['token' => $token, 'password' => 'kurz', 'password_repeat' => 'kurz']);
t('Kurzes Passwort abgelehnt', 200, $short['status']);
$r = http('b', "invite.php?token=$token", ['token' => $token, 'password' => 'erikas-langes-passwort', 'password_repeat' => 'erikas-langes-passwort']);
t('Danach direkt zur Einrichtung', 'security.php', $to($r));
t('Link verbraucht', true, str_contains(http('c', "invite.php?token=$token")['body'], 'ungültig'));

echo "== Zweiter Faktor ist Pflicht ==\n";
foreach (['index', 'settings', 'users', 'messages', 'log', 'mailboxes'] as $name) {
    t("$name.php gesperrt", 'security.php', $to(http('b', "$name.php")));
}
$r = http('b', 'security.php', ['action' => 'change_password', 'current_password' => 'erikas-langes-passwort', 'new_password' => 'anderes-langes-passwort']);
t('Andere Aktionen gesperrt', true, password_verify('erikas-langes-passwort', (string) Users::findByName('erika')['password_hash']));
$setup = http('b', 'security.php', ['action' => 'start_2fa']);
preg_match('~<span class="mono">([A-Z2-7]+)=*</span>~', $setup['body'], $m);
$erikaSecret = $m[1] ?? '';
preg_match('~<pre class="codes">(.*?)</pre>~s', $setup['body'], $pre);
preg_match('~data-download-text="([^"]*)"~', $setup['body'], $dl);
$codes = preg_split('~\s+~', trim($pre[1] ?? ''));
$text = html_entity_decode($dl[1] ?? '', ENT_QUOTES);
t('Codes als Textdatei: alle Codes und der Benutzer', [true, true], [count($codes) > 1 && array_filter($codes, static fn (string $c): bool => !str_contains($text, "\r\n$c\r\n")) === [], str_contains($text, ': erika')]);
http('b', 'security.php', ['action' => 'confirm_2fa', 'code' => Totp::codeAt($erikaSecret, time())]);
$erika = (int) Users::findByName('erika')['id'];
t('2FA nur für diesen Benutzer', [true, true], [TwoFactor::isEnabled($erika), Crypto::decrypt((string) Users::admin()['totp_secret_enc'], 'totp') === $secret]);

echo "== Rechte ==\n";
foreach (['settings', 'status', 'users'] as $name) {
    t("$name.php nur für Admin", 'index.php', $to(http('b', "$name.php")));
}
foreach (['messages', 'mailboxes', 'train', 'mystatus'] as $name) {
    t("$name.php nicht für den Admin", 'users.php', $to(http('a', "$name.php")));
}
t('Benutzer erreicht seine Seiten', [200, 200], [http('b', 'mailboxes.php')['status'], http('b', 'log.php')['status']]);
http('b', 'users.php', ['_page' => 'security.php', 'action' => 'create', 'username' => 'eindringling']);
t('Benutzer legt niemanden an', null, Users::findByName('eindringling'));
t('Admin-Aktion auf Admin wirkungslos', true, (function () use ($admin): bool { http('a', 'users.php', ['action' => 'delete', 'user_id' => $admin['id']]); return Users::admin() !== null; })());

echo "== Passwort ändern, sperren, löschen ==\n";
http('b', 'security.php', ['action' => 'change_password', 'current_password' => 'falsch', 'new_password' => 'neues-langes-passwort']);
t('Falsches altes Passwort', true, password_verify('erikas-langes-passwort', (string) Users::find($erika)['password_hash']));
http('b', 'security.php', ['action' => 'change_password', 'current_password' => 'erikas-langes-passwort', 'new_password' => 'neues-langes-passwort']);
t('Passwort geändert', true, password_verify('neues-langes-passwort', (string) Users::find($erika)['password_hash']));
http('b', 'security.php', ['action' => 'disable_2fa', 'password' => 'neues-langes-passwort', 'code' => Totp::codeAt($erikaSecret, time() + 30)]);
t('Einziger Faktor bleibt', true, TwoFactor::isEnabled($erika));
http('a', 'users.php', ['action' => 'toggle', 'user_id' => $erika]);
t('Sperre wirkt sofort', 'login.php', $to(http('b', 'security.php')));
t('Gesperrt: keine Anmeldung', true, str_contains($signIn('b', 'erika', 'neues-langes-passwort', $erikaSecret)['body'], 'Benutzername oder Passwort'));
http('a', 'users.php', ['action' => 'toggle', 'user_id' => $erika]);

echo "== Neuer Link ersetzt den zweiten Faktor nicht ==\n";
$token = Users::createInvite($erika);
$r = http('d', "invite.php?token=$token", ['token' => $token, 'password' => 'drittes-langes-passwort', 'password_repeat' => 'drittes-langes-passwort']);
t('Mit 2FA geht es zur Anmeldung', 'login.php', $to($r));
t('Keine Sitzung ohne Code', 'login.php', $to(http('d', 'security.php')));
t('Anmeldung mit Code', 'index.php', $to($signIn('d', 'erika', 'drittes-langes-passwort', $erikaSecret)));
http('a', 'users.php', ['action' => 'invite', 'user_id' => $erika, 'reset_factor' => '1']);
t('2FA bleibt bis zum Einlösen des Links', true, TwoFactor::isEnabled($erika));

http('a', 'users.php', ['action' => 'delete', 'user_id' => $erika]);
t('Benutzer gelöscht', [null, 0], [Users::find($erika), (int) DB::fetchValue('SELECT COUNT(*) FROM totp_recovery_codes WHERE user_id = ?', [$erika])]);
t('Sitzung endet', 'login.php', $to(http('d', 'security.php')));

echo "== Raten ==\n";
foreach (range(1, 10) as $i) { $signIn('e', 'admin', "falsch-$i"); }
t('Konto wird gebremst', true, str_contains($signIn('e', 'admin', 'altes-admin-passwort')['body'], '15 Minuten'));
proc_terminate($server);

echo "== Ohne Schemadatei ==\n";
rename('/app/database/schema.sql', '/app/database/schema.weg');
$logged = static fn (): string => (string) @file_get_contents((string) \App\Support\Logger::path('error', date('Y-m-d')));
$before = substr_count($logged(), 'schema');
\App\Support\Migration::runAll();
t('Migration läuft auch ohne Schemadatei', $before, substr_count($logged(), 'schema'));
rename('/app/database/schema.weg', '/app/database/schema.sql');

echo $fail === 0 ? "ALLES BESTANDEN\n" : "$fail FEHLGESCHLAGEN\n";
exit($fail === 0 ? 0 : 1);
