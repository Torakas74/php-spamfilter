<?php
declare(strict_types=1);
require '/app/src/bootstrap.php';
use App\Config\Database as DB;
use App\Config\Settings;
use App\Spam\MailboxRunner;
$spec='{' . getenv('IMAP_HOST') . ':993/imap/ssl/novalidate-cert}'; $user='sa'.time(); $fail=0;
function t(string $n, mixed $e, mixed $a): void { global $fail; if ($e===$a) echo "  ok   $n\n"; else { $fail++; echo "  FEHL $n: ".json_encode($e)." != ".json_encode($a)."\n"; } }
$c=imap_open($spec.'INBOX',$user,'pass'); imap_createmailbox($c,$spec.'Spam'); imap_createmailbox($c,$spec.'Quarantine');
$mk=fn($from,$subj,$body,$extra='')=>"Received: from mail.sender.test (mail.sender.test [93.184.216.34]) by mx.example.org with ESMTP id A1; ".date('r')."\r\n{$extra}From: <$from>\r\nTo: <t@example.org>\r\nSubject: $subj\r\nDate: ".date('r')."\r\nMessage-ID: <".uniqid()."@sender.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n$body\r\n";
imap_append($c,$spec.'INBOX',$mk('anna@kunde.test','Termin am Dienstag',"Hallo,\r\npasst dir Dienstag um 10 Uhr für die Besprechung?\r\nViele Grüße, Anna"));
imap_append($c,$spec.'INBOX',$mk('x@evil.test','Your account has been hacked',"I installed a malware on your device. I recorded you through your webcam while you were on an adult website.\r\nSend 500 USD in bitcoin to my wallet 1BoatSLRHtKNngkdXEeobR76b53LETtpyT. You have 48 hours to make the payment."));
Settings::set('imap.driver', getenv('DRIVER') ?: 'native'); Settings::set('use_dnsbl', getenv('DNSBL') === false ? '1' : getenv('DNSBL')); Settings::set('schedule.auto', '0'); Settings::set('use_rdap','0'); Settings::set('sa.enabled','1'); Settings::set('log.level','debug');
foreach (\App\Blacklist\SourceRegistry::all() as $n=>$s) Settings::set("sources.$n.enabled",'0');
$id=DB::insert("INSERT INTO mailboxes (name,imap_host,imap_port,imap_username,imap_password_enc,imap_validate_cert,spam_folder,quarantine_folder,bayes_backend,use_bayes,use_heuristics,sa_enabled) VALUES ('sa',?,993,?,'',0,'Spam','Quarantine','custom',0,1,1)",[getenv('IMAP_HOST'), $user]);
DB::execute('UPDATE mailboxes SET imap_password_enc=? WHERE id=?',[\App\Security\Crypto::encrypt('pass',"imap:$id"),$id]);
function subjects(string $f): array { global $c,$spec; imap_reopen($c,$spec.$f); $n=imap_num_msg($c); $o=[]; foreach($n?imap_fetch_overview($c,"1:$n"):[] as $m){$o[$m->subject]=(bool)$m->seen;} ksort($o); return $o; }
$before=array_keys(subjects('INBOX'));
\App\Cron\JobRunner::run('cron');
\App\Cron\JobRunner::run('cron');
$after=array_merge(array_keys(subjects('INBOX')),array_keys(subjects('Spam'))); sort($after); sort($before);
t('Kein Mailverlust',$before,$after);
echo "----- cron-Protokoll\n"; echo implode("\n", array_map(fn($l)=>strlen($l)>520?substr($l,0,520).' [..'.strlen($l).']':$l, \App\Support\Logger::tail('cron',400))), "\n----- Ende\n";
printf("Zeilen gesamt %d, Warnungen/Fehler %d, redacted %d\n", count(\App\Support\Logger::tail('cron',5000)), count(\App\Support\Logger::tail('cron',5000,'','warning')), count(\App\Support\Logger::tail('cron',5000,'','','redacted')));
$server = proc_open('exec php -S 127.0.0.1:8080 -t /app/public', [1 => ['file', '/tmp/s.log', 'a'], 2 => ['file', '/tmp/s.log', 'a']], $pipes); sleep(1);
function http(string $path, ?array $post = null): array {
    $h = curl_init('http://127.0.0.1:8080/' . $path);
    curl_setopt_array($h, [CURLOPT_RETURNTRANSFER => true, CURLOPT_COOKIEJAR => '/tmp/jar', CURLOPT_COOKIEFILE => '/tmp/jar']);
    if ($post !== null) { curl_setopt($h, CURLOPT_POSTFIELDS, http_build_query($post)); }
    $body = (string) curl_exec($h); curl_setopt($h, CURLOPT_COOKIELIST, 'FLUSH');
    preg_match('/name="_csrf" value="([a-f0-9]+)"/', $body, $m);
    return ['status' => curl_getinfo($h, CURLINFO_RESPONSE_CODE), 'body' => $body, 'csrf' => $m[1] ?? ''];
}
t('Ohne Anmeldung kein Download', false, str_contains(http('log.php?download=1&channel=cron')['body'], ' DEBUG '));
\App\Security\Auth::setPassword('ein-langes-testpasswort');
$p = http('login.php'); http('login.php', ['_csrf' => $p['csrf'], 'action' => 'login', 'username' => 'admin', 'password' => 'ein-langes-testpasswort']);
// Without a second factor everything stays locked: set it up through the page.
require_once '/app/src/Security/Totp.php';
$p = http('security.php');
$setup = http('security.php', ['_csrf' => $p['csrf'], 'action' => 'start_2fa']);
preg_match('~<span class="mono">([A-Z2-7]+)=*</span>~', $setup['body'], $m);
http('security.php', ['_csrf' => $setup['csrf'], 'action' => 'confirm_2fa', 'code' => \App\Security\Totp::codeAt($m[1] ?? '', time())]);
$p = http('log.php');
t('Seite zeigt Cron-Protokoll', true, $p['status'] === 200 && str_contains($p['body'], 'log.php') && str_contains($p['body'], 'INFO'));
t('Keine PHP-Meldungen', 0, preg_match('/Warning:|Fatal error|Notice:|Deprecated:/', $p['body']));
preg_match('~<pre class="log">(.*?)</pre>~s', http('log.php?level=warning')['body'], $m);
t('Stufenfilter ohne Debug', false, str_contains($m[1] ?? 'DEBUG', ' DEBUG '));
t('Download liefert Datei', true, str_starts_with(http('log.php?download=1&channel=cron')['body'], '['));
t('Fremder Kanal/Pfad abgewiesen', null, \App\Support\Logger::path('../config', ''));
echo "== Seiten ==\n";
$broken = [];
$check = static function (array $names) use (&$broken): void {
    foreach ($names as $name) {
        $page = http("$name.php");
        if ($page['status'] !== 200 || preg_match('/(Warning|Fatal error|Notice|Deprecated):|Uncaught/', $page['body'])) { $broken[] = $name; }
    }
};
$check(['index', 'settings', 'status', 'rules', 'log', 'security', 'users']);
$p = http('settings.php');
http('settings.php', ['_csrf' => $p['csrf'], 'action' => 'save_schedule', 'hour_update_lists' => '2', 'hour_update_rules' => '99', 'hour_maintenance' => '5', 'maintenance_weekday' => '3']);
$p = http('settings.php');
preg_match_all('/name="(hour_[a-z_]+)" value="(\d+)"/', $p['body'], $m);
t('Zeitplan gespeichert, Stunde begrenzt', ['hour_update_lists' => '2', 'hour_update_rules' => '23', 'hour_maintenance' => '5'], array_combine($m[1], $m[2]));
t('Haken entfernt schaltet ab', false, str_contains($p['body'], 'name="schedule_auto" value="1" checked'));
require '/app/tools/e2e/helpers.php';
$user = makeUser('nutzer', 'ein-langes-nutzerpasswort');
DB::execute('UPDATE mailboxes SET user_id = ? WHERE id = ?', [$user['id'], $id]);
signInAs('http', 'nutzer', 'ein-langes-nutzerpasswort', $user['secret']);
$check(['index', 'messages', 'mailboxes', 'train', 'rules', 'log', 'security']);
t('Alle Seiten ohne PHP-Meldungen', [], $broken);
$p = http('mailboxes.php');
t('Löschen mit Rückfrage', 1, preg_match('/data-confirm="[^"]*sa[^"]*"/', $p['body']));
http('mailboxes.php', ['_csrf' => 'falsch', 'action' => 'delete', 'id' => $id]);
t('Ohne gültiges Token wird nichts gelöscht', 1, (int) DB::fetchValue('SELECT COUNT(*) FROM mailboxes'));
http('mailboxes.php', ['_csrf' => $p['csrf'], 'action' => 'delete', 'id' => $id]);
t('Löschen über die Oberfläche', 0, (int) DB::fetchValue('SELECT COUNT(*) FROM mailboxes'));
proc_terminate($server);
echo $fail ? "$fail FEHLGESCHLAGEN\n" : "ALLES BESTANDEN\n";
