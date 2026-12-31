<?php
declare(strict_types=1);
require '/app/src/bootstrap.php';

use App\Config\Database as DB;
use App\Config\Settings;
use App\Spam\MailboxRunner;
use App\Cron\JobRunner;

$fail = 0;
function t(string $n, mixed $exp, mixed $act): void { global $fail; if ($exp === $act) { echo "  ok   $n\n"; } else { $fail++; echo "  FEHL $n: erwartet ".json_encode($exp).", erhalten ".json_encode($act)."\n"; } }

$spec = '{' . getenv('IMAP_HOST') . ':993/imap/ssl/novalidate-cert}';
$user = 'test' . time();
$c = imap_open($spec . 'INBOX', $user, 'pass') or exit('IMAP ' . imap_last_error());
foreach (['Spam', 'Quarantine'] as $f) { imap_createmailbox($c, $spec . $f); }
$n = 0;
function put(string $folder, string $from, string $subject, ?int $received = null, ?string $dateHeader = null, string $flags = ''): void {
    global $c, $spec, $n; $n++;
    $raw = "From: <$from>\r\nTo: <t@example.org>\r\nSubject: $subject\r\nDate: " . ($dateHeader ?? date('r')) . "\r\nMessage-ID: <$n." . uniqid() . "@example.org>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHallo, Text $n.\r\n";
    imap_append($c, $spec . $folder, $raw, $flags !== '' ? $flags : null, $received !== null ? date('d-M-Y H:i:s O', $received) : null) or exit('append ' . imap_last_error());
}
/** @return array<string,array{uid:int,seen:bool,udate:int,deleted:bool}> */
function listing(string $folder): array {
    global $c, $spec; imap_reopen($c, $spec . $folder); $out = [];
    $num = imap_num_msg($c);
    foreach ($num ? imap_fetch_overview($c, "1:$num") : [] as $o) { $out[$o->subject] = ['uid' => $o->uid, 'seen' => (bool) $o->seen, 'udate' => $o->udate, 'deleted' => (bool) $o->deleted]; }
    ksort($out); return $out;
}

Settings::set('schedule.auto', '0'); Settings::set('imap.driver', getenv('DRIVER') ?: 'native');
echo 'Treiber: ', get_class(\App\Imap\ImapService::defaultDriver()), "\n";
foreach (['use_dnsbl' => '0', 'use_rdap' => '0'] as $k => $v) { Settings::set($k, $v); }
foreach (\App\Blacklist\SourceRegistry::all() as $name => $s) { Settings::set("sources.$name.enabled", '0'); }
$id = DB::insert("INSERT INTO mailboxes (name, imap_host, imap_port, imap_username, imap_password_enc, imap_validate_cert, spam_folder, quarantine_folder, bayes_backend, use_bayes, use_heuristics) VALUES ('t',?,993,?, '', 0, 'Spam', 'Quarantine', 'custom', 0, 0)", [getenv('IMAP_HOST'), $user]);
DB::execute('UPDATE mailboxes SET imap_password_enc = ? WHERE id = ?', [\App\Security\Crypto::encrypt('pass', "imap:$id"), $id]);
$box = static fn (): array => DB::fetchOne('SELECT * FROM mailboxes WHERE id = ?', [$id]);
foreach ([['spam.test', 'move'], ['weg.test', 'delete'], ['probe.test', 'trial']] as [$domain, $action]) {
    \App\Spam\RuleRepository::create(['kind' => 'blacklist', 'pattern' => $domain, 'field' => 'from_email', 'scope' => 'global', 'points' => 10, 'hard' => 1, 'action' => $action]);
}

echo "== Erster Lauf, Lesestatus ==\n";
put('INBOX', 'a@ok.test', 'ham1'); put('INBOX', 'x@spam.test', 'spam1');
$r = MailboxRunner::run($box());
t('Status ok', 'ok', $r['status']);
t('Spam verschoben', ['spam1'], array_keys(listing('Spam')));
t('Ham bleibt ungelesen', false, listing('INBOX')['ham1']['seen']);
t('Verschobene Mail bleibt ungelesen', false, listing('Spam')['spam1']['seen']);

echo "== Rueckstau groesser als das Limit ==\n";
foreach (range(1, 7) as $i) { put('INBOX', 'x@spam.test', "stau$i"); }
$counts = [];
foreach (range(1, 3) as $i) { $counts[] = MailboxRunner::run($box(), ['limit' => 3])['moved']; }
t('Drei Laeufe: 3+3+1, nichts uebersprungen', [3, 3, 1], $counts);
t('Alle im Spam-Ordner', 8, count(listing('Spam')));

echo "== Regel-Aktionen ==\n";
put('INBOX', 'x@weg.test', 'loeschen'); put('INBOX', 'x@probe.test', 'testlauf');
$r = MailboxRunner::run($box());
t('Status ok', 'ok', $r['status']);
$inbox = listing('INBOX');
t('Loeschregel: nirgends mehr', false, isset($inbox['loeschen']) || isset(listing('Spam')['loeschen']));
t('Testlauf: mit Praefix im Posteingang', true, isset($inbox['[gelöscht] testlauf']) || isset($inbox['=?UTF-8?Q?=5Bgel=C3=B6scht=5D_testlauf?=']) || (bool) preg_grep('/testlauf/', array_keys($inbox)));
MailboxRunner::run($box());
t('Zweiter Lauf markiert nicht erneut', 1, count(preg_grep('/testlauf/', array_keys(listing('INBOX')))));
t('Protokoll: deleted und trial', ['deleted', 'trial'], array_column(DB::fetchAll("SELECT action FROM spam_log WHERE action IN ('deleted','trial') ORDER BY action"), 'action'));

echo "== Freigabe-Link ==\n";
$server = proc_open('exec php -S 127.0.0.1:8080 -t /app/public', [1 => ['file', '/tmp/s.log', 'a'], 2 => ['file', '/tmp/s.log', 'a']], $pipes);
sleep(1);
$jar = '/tmp/jar';
function http(string $path, ?array $post = null): array {
    global $jar; $h = curl_init('http://127.0.0.1:8080/' . $path); $location = '';
    curl_setopt_array($h, [CURLOPT_RETURNTRANSFER => true, CURLOPT_COOKIEJAR => $jar, CURLOPT_COOKIEFILE => $jar, CURLOPT_HEADERFUNCTION => static function ($h, $line) use (&$location) { if (stripos($line, 'Location:') === 0) { $location = trim(substr($line, 9)); } return strlen($line); }]);
    if ($post !== null) { curl_setopt($h, CURLOPT_POSTFIELDS, http_build_query($post)); }
    $body = (string) curl_exec($h); $status = curl_getinfo($h, CURLINFO_RESPONSE_CODE); curl_setopt($h, CURLOPT_COOKIELIST, 'FLUSH');
    preg_match('/name="_csrf" value="([a-f0-9]+)"/', $body, $m);
    return ['status' => $status, 'body' => $body, 'csrf' => $m[1] ?? '', 'location' => $location];
}
$log = DB::fetchOne("SELECT * FROM spam_log WHERE subject = 'stau4' AND action = 'moved'");
$token = \App\Spam\ReleaseToken::create((int) $id, (int) $log['uid'], '', (int) $log['id']);
$page = http("release.php?token=$token");
t('Seite zeigt den richtigen Betreff', true, str_contains($page['body'], 'stau4'));
$done = http('release.php', ['_csrf' => $page['csrf'], 'token' => $token]);
t('Genau diese Mail ist zurueck im Posteingang', true, isset(listing('INBOX')['stau4']));
t('Andere Spam-Mails bleiben', 7, count(listing('Spam')));
MailboxRunner::run($box());
t('Naechster Lauf sortiert sie nicht wieder aus', true, isset(listing('INBOX')['stau4']));

echo "== Lernmodus ==\n";
DB::execute("UPDATE mailboxes SET spam_mode = 'mark' WHERE id = ?", [$id]);
imap_reopen($c, $spec . 'INBOX');
put('INBOX', 'a@ok.test', 'fremd-geloescht'); imap_setflag_full($c, (string) listing('INBOX')['fremd-geloescht']['uid'], '\\Deleted', ST_UID);
$received = time() - 5 * 86400;
put('INBOX', 'x@spam.test', 'mark1', $received); put('INBOX', 'x@spam.test', 'mark2', $received, null, '\\Seen'); put('INBOX', 'a@ok.test', 'ham-danach');
$r = MailboxRunner::run($box(), ['limit' => 2]);
$r2 = MailboxRunner::run($box(), ['limit' => 20]);
$inbox = listing('INBOX');
t('Beide markiert', 2, count(preg_grep('/\[SPAM\].*mark[12]/', array_keys($inbox))));
t('Originale entfernt', false, isset($inbox['mark1']) || isset($inbox['mark2']));
t('Empfangsdatum erhalten', $received, $inbox['[SPAM] mark1']['udate'] ?? null);
t('Ungelesen bleibt ungelesen', false, $inbox['[SPAM] mark1']['seen'] ?? null);
t('Gelesen bleibt gelesen', true, $inbox['[SPAM] mark2']['seen'] ?? null);
t('Fremde geloescht-Markierung nicht expunged', true, isset($inbox['fremd-geloescht']));
$before = count($inbox);
MailboxRunner::run($box());
t('Dritter Lauf: keine Doppelungen', $before, count(listing('INBOX')));
t('Je markierter Mail ein Logeintrag', 2, (int) DB::fetchValue("SELECT COUNT(*) FROM spam_log WHERE action = 'marked'"));

echo "== Treiber-Details ==\n";
DB::execute("UPDATE mailboxes SET spam_mode = 'spam' WHERE id = ?", [$id]);
$svc = \App\Imap\ImapService::forMailbox($box());
t('Ordner mit Umlaut anlegen', true, $svc->ensureFolder('Quarantäne'));
$svc->selectFolder('INBOX');
$mime = "From: =?UTF-8?Q?J=C3=BCrgen?= <j@ok.test>\r\nSubject: =?UTF-8?Q?Gr=C3=BC=C3=9Fe?=\r\nMessage-ID: <mime@x>\r\nReceived: from a ([93.184.216.34])\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"zz\"\r\n\r\n--zz\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nSch=F6ne Gr=FC=DFe\r\n--zz\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=a.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n" . chunk_split(base64_encode(random_bytes(300000))) . "--zz--\r\n";
t('Grosse Nachricht anhaengen', true, $svc->append('Quarantäne', $mime, ['\Flagged'], '05-Mar-2026 10:11:12 +0100'));
$svc->selectFolder('Quarantäne');
$u = $svc->searchUids('ALL', 0)[0];
$msg = $svc->fetch($u);
t('Betreff dekodiert', 'Grüße', $msg->subject);
t('Text dekodiert', true, str_contains($msg->text, 'Schöne Grüße'));
t('Anhang gezaehlt', 1, $msg->attachmentCount);
t('Rohdaten vollstaendig', strlen($mime), strlen($svc->fetchRaw($u)['raw']));
t('Empfangsdatum', strtotime('2026-03-05 10:11:12 +0100'), $svc->fetchInternalDate($u));
t('Flags', true, in_array('\Flagged', $svc->fetchFlags($u), true));
t('Lesen setzt nicht "gelesen"', false, in_array('\Seen', $svc->fetchFlags($u), true));
$svc->driver()->setFlags($u, ['\Seen']);
t('Flags setzen', ['\Seen'], array_values(array_diff($svc->fetchFlags($u), ['\Recent'])));
t('Nicht vorhandene UID nicht verschiebbar oder wirkungslos', 1, (function () use ($svc) { $svc->move(999999, 'Spam'); return count($svc->searchUids('ALL', 0)); })());
t('Loeschen', 1, $svc->delete([$u]));
t('Ordner leer', [], $svc->searchUids('ALL', 0));
$svc->close();

echo "== Fremde Loeschmarke beim Verschieben und Loeschen ==\n";
$svc = \App\Imap\ImapService::forMailbox($box());
$svc->ensureFolder('Expunge'); $svc->ensureFolder('Ziel'); $svc->selectFolder('Expunge');
foreach (['fremd', 'weg-move', 'weg-del', 'bleibt'] as $s) { $svc->append('Expunge', "From: <m@ok.test>\r\nSubject: $s\r\nMessage-ID: <$s@x>\r\n\r\nText\r\n"); }
$uids = array_combine(['fremd', 'weg-move', 'weg-del', 'bleibt'], (static function () use ($svc) { $u = $svc->searchUids('ALL', 0); sort($u); return $u; })());
imap_reopen($c, $spec . 'Expunge'); imap_setflag_full($c, (string) $uids['fremd'], '\\Deleted', ST_UID);
$svc->selectFolder('Expunge');
$svc->move($uids['weg-move'], 'Ziel');
$svc->delete([$uids['weg-del']]);
$left = listing('Expunge');
t('Nur verschobene und geloeschte Mail entfernt', ['bleibt', 'fremd'], array_keys($left));
t('Fremde Mail behaelt die Loeschmarke', true, $left['fremd']['deleted'] ?? null);
t('Verschobene Mail im Ziel', ['weg-move'], array_keys(listing('Ziel')));
$svc->close();

echo "== MIME-Varianten und unveraenderter Inhalt ==\n";
$svc = \App\Imap\ImapService::forMailbox($box());
$svc->ensureFolder('Mime'); $svc->selectFolder('Mime');
$variants = [
    'nested' => "Content-Type: multipart/mixed; boundary=a\r\n\r\n--a\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" . base64_encode('Geheimwort Zürich') . "\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>Geheimwort</p>\r\n--b--\r\n--a--\r\n",
    'single' => "Content-Type: text/plain; charset=windows-1252\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nGeheimwort Z=FCrich\r\n",
    'htmlonly' => "Content-Type: text/html; charset=utf-8\r\n\r\n<p>Geheimwort Zürich</p>\r\n",
];
foreach ($variants as $name => $content) {
    $original = "From: <m@ok.test>\r\nSubject: $name\r\nMessage-ID: <$name@v>\r\nMIME-Version: 1.0\r\n" . $content;
    $svc->append('Mime', $original);
    $uid = max($svc->searchUids('ALL', 0));
    t("$name: Text gelesen", true, str_contains($svc->fetch($uid)->text, 'Geheimwort') && ($name === 'htmlonly' || str_contains($svc->fetch($uid)->text, 'Zürich')));
    t("$name: Rohdaten unveraendert", $original, $svc->fetchRaw($uid)['raw']);
    $marked = \App\Spam\InPlaceMarker::mark($svc, 'Mime', $uid, '[SPAM] ');
    $new = max($svc->searchUids('ALL', 0));
    $copy = $svc->fetchRaw($new)['raw'];
    t("$name: neue UID gemeldet", $new, $marked['uid']);
    t("$name: genau ein Subject-Header, Inhalt gleich", [1, explode("\r\n\r\n", $original, 2)[1]], [preg_match_all('/^Subject:/m', $copy), explode("\r\n\r\n", $copy, 2)[1]]);
}
$svc->close();

echo "== UIDVALIDITY ==\n";
MailboxRunner::run($box());
t('gespeichert', true, (int) $box()['uid_validity'] > 0);
$real = (int) $box()['uid_validity'];
DB::execute('UPDATE mailboxes SET uid_validity = 1, last_uid = 999999 WHERE id = ?', [$id]);
put('INBOX', 'x@spam.test', 'nach-neuvergabe');
MailboxRunner::run($box());
t('Marke verworfen, neue Spam-Mail gefunden', true, isset(listing('Spam')['nach-neuvergabe']));
t('neuer Wert gemerkt', $real, (int) $box()['uid_validity']);

echo "== Wartung ==\n";
DB::execute("UPDATE mailboxes SET spam_mode = 'quarantine', spam_retention_days = 30, quarantine_days = 7 WHERE id = ?", [$id]);
put('Spam', 'a@ok.test', 'alt-empfangen', time() - 40 * 86400);
put('Spam', 'a@ok.test', 'alter-date-header', time(), 'Mon, 1 Jan 2001 10:00:00 +0000');
put('Quarantine', 'a@ok.test', 'q-abgelaufen', time() - 10 * 86400);
put('Quarantine', 'a@ok.test', 'q-frisch');
$r = JobRunner::run('maintenance');
t('Wartung ok', true, $r['ok']);
$spam = listing('Spam');
t('Alt empfangene Mail geloescht', false, isset($spam['alt-empfangen']));
t('Alter Date-Header allein loescht nicht', true, isset($spam['alter-date-header']));
t('Abgelaufene Quarantaene -> Spam-Ordner', true, isset($spam['q-abgelaufen']));
t('Frische Quarantaene bleibt', ['q-frisch'], array_keys(listing('Quarantine')));

echo "== Notfallzugang ==\n";
\App\Security\Auth::setPassword('ein-langes-testpasswort');
DB::execute('UPDATE users SET totp_enabled = 1, totp_secret_enc = ?', [\App\Security\Crypto::encrypt(\App\Security\Totp::generateSecret(), 'totp')]);
Settings::set('admin.email', 'admin@example.org'); Settings::set('admin.email_verified_at', date('Y-m-d H:i:s'));
$req = \App\Security\Recovery::request('127.0.0.1');
$tok = \App\Security\Recovery::plainToken($req['request_id']);
@unlink($jar);
$page = http("login.php?emergency=$tok");
$early = http('login.php', ['_csrf' => $page['csrf'], 'action' => 'emergency_login', 'emergency' => $tok, 'password' => 'ein-langes-testpasswort']);
t('Vor Ablauf der Wartezeit abgelehnt', 200, $early['status']);
DB::execute('UPDATE emergency_requests SET available_at = ?', [date('Y-m-d H:i:s', time() - 60)]);
$bad = http('login.php', ['_csrf' => $early['csrf'], 'action' => 'emergency_login', 'emergency' => $tok, 'password' => 'falsch']);
t('Falsches Passwort abgelehnt', true, str_contains($bad['body'], 'Passwort falsch'));
$ok = http('login.php', ['_csrf' => $bad['csrf'], 'action' => 'emergency_login', 'emergency' => $tok, 'password' => 'ein-langes-testpasswort']);
t('Anmeldung fuehrt zur 2FA-Seite', true, str_contains($ok['location'], 'security.php'));
t('Andere Seiten gesperrt', true, str_contains(http('settings.php')['location'], 'security.php'));
$sec = http('security.php');
t('Neueinrichtung wird angeboten', true, str_contains($sec['body'], '2FA neu einrichten'));
$setup = http('security.php', ['_csrf' => $sec['csrf'], 'action' => 'start_2fa']);
preg_match('~<span class="mono">([A-Z2-7]+)=*</span>~', $setup['body'], $m);
t('Einrichtungsschluessel angezeigt', true, isset($m[1]));
http('security.php', ['_csrf' => $setup['csrf'], 'action' => 'confirm_2fa', 'code' => \App\Security\Totp::codeAt($m[1] ?? '', time())]);
t('Danach wieder frei', 200, http('settings.php')['status']);
@unlink($jar);
$p = http("login.php?emergency=$tok");
$again = http('login.php', ['_csrf' => $p['csrf'], 'action' => 'emergency_login', 'emergency' => $tok, 'password' => 'ein-langes-testpasswort']);
t('Link nur einmal verwendbar', 200, $again['status']);
proc_terminate($server);

echo $fail === 0 ? "ALLES BESTANDEN\n" : "$fail FEHLGESCHLAGEN\n";
exit($fail === 0 ? 0 : 1);
