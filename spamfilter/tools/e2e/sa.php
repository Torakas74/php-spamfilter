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
Settings::set('imap.driver', getenv('DRIVER') ?: 'native'); Settings::set('use_dnsbl', getenv('DNSBL') === false ? '1' : getenv('DNSBL')); Settings::set('use_rdap','0'); Settings::set('sa.enabled','1'); Settings::set('log.level','info');
foreach (\App\Blacklist\SourceRegistry::all() as $n=>$s) Settings::set("sources.$n.enabled",'0');
$id=DB::insert("INSERT INTO mailboxes (name,imap_host,imap_port,imap_username,imap_password_enc,imap_validate_cert,spam_folder,quarantine_folder,bayes_backend,use_bayes,use_heuristics,sa_enabled) VALUES ('sa',?,993,?,'',0,'Spam','Quarantine','custom',0,1,1)",[getenv('IMAP_HOST'), $user]);
DB::execute('UPDATE mailboxes SET imap_password_enc=? WHERE id=?',[\App\Security\Crypto::encrypt('pass',"imap:$id"),$id]);
function subjects(string $f): array { global $c,$spec; imap_reopen($c,$spec.$f); $n=imap_num_msg($c); $o=[]; foreach($n?imap_fetch_overview($c,"1:$n"):[] as $m){$o[$m->subject]=(bool)$m->seen;} ksort($o); return $o; }
$before=array_keys(subjects('INBOX'));
$start=microtime(true); $r=MailboxRunner::run(DB::fetchOne('SELECT * FROM mailboxes WHERE id=?',[$id]));
printf("Lauf: %.2fs, Status %s\n", microtime(true)-$start, $r['status']);
t('Erpressungsmail im Spam-Ordner',['Your account has been hacked'],array_keys(subjects('Spam')));
t('Normale Mail bleibt, ungelesen',['Termin am Dienstag'=>false],subjects('INBOX'));
$after=array_merge(array_keys(subjects('INBOX')),array_keys(subjects('Spam'))); sort($after); sort($before);
t('Kein Mailverlust',$before,$after);
foreach (DB::fetchAll('SELECT * FROM spam_log') as $row) echo "  {$row['action']} {$row["score"]} {$row['subject']}\n     ".substr((string)json_encode($row,JSON_UNESCAPED_UNICODE),0,260)."\n";
echo "Spitzenspeicher ".round(memory_get_peak_usage(true)/1048576)." MB\n";
echo $fail ? "$fail FEHLGESCHLAGEN\n" : "ALLES BESTANDEN\n"; exit($fail?1:0);
