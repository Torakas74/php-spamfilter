<?php
declare(strict_types=1);
require '/app/src/bootstrap.php';
use App\Config\Database as DB;
use App\Config\Settings;
use App\Spam\MailboxRunner;
use App\Support\OwnMail;
$fail = 0;
function t(string $n, mixed $exp, mixed $act): void { global $fail; if ($exp === $act) { echo "  ok   $n\n"; } else { $fail++; echo "  FEHL $n: erwartet ".json_encode($exp).", erhalten ".json_encode($act)."\n"; } }
$spec = '{' . getenv('IMAP_HOST') . ':993/imap/ssl/novalidate-cert}';
$user = 'own' . time();
$c = imap_open($spec . 'INBOX', $user, 'pass') or exit('IMAP ' . imap_last_error());
imap_createmailbox($c, $spec . 'Spam');
Settings::set('imap.driver', getenv('DRIVER') ?: 'native'); Settings::set('use_dnsbl','0'); Settings::set('use_rdap','0');
foreach (\App\Blacklist\SourceRegistry::all() as $name => $s) { Settings::set("sources.$name.enabled", '0'); }
$id = DB::insert("INSERT INTO mailboxes (name, imap_host, imap_port, imap_username, imap_password_enc, imap_validate_cert, spam_folder, quarantine_folder, bayes_backend, use_bayes, use_heuristics) VALUES ('o',?,993,?, '', 0, 'Spam', 'Quarantine', 'custom', 0, 0)", [getenv('IMAP_HOST'), $user]);
DB::execute('UPDATE mailboxes SET imap_password_enc = ? WHERE id = ?', [\App\Security\Crypto::encrypt('pass', "imap:$id"), $id]);
\App\Spam\RuleRepository::create(['kind' => 'blacklist', 'pattern' => 'spam.test', 'field' => 'from_email', 'scope' => 'global', 'points' => 10, 'hard' => 1, 'action' => 'move']);
$put = function (string $subject, string $extra) use ($c, $spec): void {
    imap_append($c, $spec . 'INBOX', "From: <x@spam.test>\r\nTo: <t@example.org>\r\nSubject: $subject\r\nDate: " . date('r') . "\r\n$extra\r\nContent-Type: text/plain\r\n\r\nText\r\n") or exit('append ' . imap_last_error());
};
$mid = OwnMail::newMessageId('filter@example.org');
$put('signiert', "Message-ID: $mid\r\nX-Spamfilter-Report: " . OwnMail::sign($mid));
$put('[Spamfilter-Tagesreport] gefaelscht', "Message-ID: <f@spam.test>\r\nX-Spamfilter-Report: 1");
MailboxRunner::run(DB::fetchOne('SELECT * FROM mailboxes WHERE id = ?', [$id]));
$list = function (string $folder) use ($c, $spec): array { imap_reopen($c, $spec . $folder); $n = imap_num_msg($c); $o = $n ? array_map(fn($x) => $x->subject, imap_fetch_overview($c, "1:$n")) : []; sort($o); return $o; };
t('Signierte Mail bleibt im Posteingang', ['signiert'], $list('INBOX'));
t('Gefälschte Mail wird aussortiert', ['[Spamfilter-Tagesreport] gefaelscht'], $list('Spam'));
// Own rules on subject and text (without "@" in the pattern).
\App\Spam\RuleRepository::create(['kind' => 'blacklist', 'pattern' => 'Meldung an YouTube', 'field' => 'subject', 'scope' => 'mailbox', 'mailbox_id' => $id, 'points' => 5, 'hard' => 1, 'action' => 'move']);
\App\Spam\RuleRepository::create(['kind' => 'blacklist', 'pattern' => 'Zauberwort', 'field' => 'body', 'scope' => 'mailbox', 'mailbox_id' => $id, 'points' => 5, 'hard' => 1, 'action' => 'move']);
$send = function (string $subject, string $body) use ($c, $spec): void {
    imap_append($c, $spec . 'INBOX', "From: <a@gut.test>\r\nTo: <t@example.org>\r\nSubject: $subject\r\nDate: " . date('r') . "\r\nMessage-ID: <" . md5($subject) . "@gut.test>\r\nContent-Type: text/plain\r\n\r\n$body\r\n") or exit('append ' . imap_last_error());
};
$send('Danke fuer deine Meldung an YouTube', 'Text');
$send('Textregel', 'Hier steht das Zauberwort.');
$send('harmlos', 'Text');
MailboxRunner::run(DB::fetchOne('SELECT * FROM mailboxes WHERE id = ?', [$id]));
t('Betreff- und Textregel greifen', ['Danke fuer deine Meldung an YouTube', 'Textregel', '[Spamfilter-Tagesreport] gefaelscht'], $list('Spam'));
t('Harmlose Mail bleibt', ['harmlos', 'signiert'], $list('INBOX'));
echo $fail === 0 ? "ALLES BESTANDEN\n" : "$fail FEHLGESCHLAGEN\n";
exit($fail > 0 ? 1 : 0);
