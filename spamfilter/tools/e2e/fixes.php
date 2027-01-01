<?php
// Whitelist proof, Bayes rotation, SMTP defaults and observation mode.
declare(strict_types=1);
require '/app/src/bootstrap.php';
use App\Config\Database as DB;
use App\Config\Settings;
use App\Spam\MailboxRunner;

$fail = 0;
function t(string $n, mixed $exp, mixed $act): void { global $fail; if ($exp === $act) { echo "  ok   $n\n"; } else { $fail++; echo "  FEHL $n: erwartet " . json_encode($exp) . ', erhalten ' . json_encode($act) . "\n"; } }

$spec = '{' . getenv('IMAP_HOST') . ':993/imap/ssl/novalidate-cert}';
$user = 'fix' . time();
$c = imap_open($spec . 'INBOX', $user, 'pass') or exit('IMAP ' . imap_last_error());
Settings::set('imap.driver', getenv('DRIVER') ?: 'native');
Settings::set('use_dnsbl', '0'); Settings::set('schedule.auto', '0'); Settings::set('use_rdap', '0');
foreach (\App\Blacklist\SourceRegistry::all() as $name => $s) { Settings::set("sources.$name.enabled", '0'); }

if (!DB::isSqlite()) {
    // Column as in an older installation, then the migration.
    DB::execute("ALTER TABLE mailboxes MODIFY spam_mode ENUM('spam','quarantine','mark') NOT NULL DEFAULT 'spam'");
    \App\Support\Migration::runAll();
    t('Migration ergänzt den Beobachtungsmodus', true, str_contains((string) DB::fetchOne("SHOW COLUMNS FROM mailboxes LIKE 'spam_mode'")['Type'], "'observe'"));
}

$id = DB::insert("INSERT INTO mailboxes (name, imap_host, imap_port, imap_username, imap_password_enc, imap_validate_cert, spam_folder, quarantine_folder, spam_mode, spam_retention_days, bayes_backend, use_bayes, use_heuristics, auto_learn_spam) VALUES ('f', ?, 993, ?, '', 0, 'Spam', 'Quarantine', 'observe', 1, 'custom', 1, 0, 1)", [getenv('IMAP_HOST'), $user]);
DB::execute('UPDATE mailboxes SET imap_password_enc = ? WHERE id = ?', [\App\Security\Crypto::encrypt('pass', "imap:$id"), $id]);
$box = static fn (): array => DB::fetchOne('SELECT * FROM mailboxes WHERE id = ?', [$id]);
foreach ([['spam.test', 'move'], ['weg.test', 'delete']] as [$domain, $action]) {
    \App\Spam\RuleRepository::create(['kind' => 'blacklist', 'pattern' => $domain, 'field' => 'from_email', 'scope' => 'global', 'points' => 10, 'hard' => 1, 'action' => $action]);
}
$put = static function (string $from, string $subject, string $extra = '', ?int $received = null) use ($c, $spec): void {
    imap_append($c, $spec . 'INBOX', "{$extra}From: <$from>\r\nTo: <t@example.org>\r\nSubject: $subject\r\nDate: " . date('r') . "\r\nMessage-ID: <" . uniqid() . "@x>\r\nContent-Type: text/plain\r\n\r\nText\r\n", null, $received !== null ? date('d-M-Y H:i:s O', $received) : null) or exit('append ' . imap_last_error());
};
$inbox = static function () use ($c, $spec): array {
    imap_reopen($c, $spec . 'INBOX'); imap_check($c);
    $n = imap_num_msg($c);
    $out = [];
    foreach ($n ? imap_fetch_overview($c, "1:$n") : [] as $m) { $out[$m->subject] = [$m->uid, (bool) $m->seen]; }
    ksort($out);
    return $out;
};

echo "== Beobachtungsmodus ==\n";
$put('a@ok.test', 'ham');
$put('x@spam.test', 'spam', '', time() - 40 * 86400);
$put('x@weg.test', 'loeschen');
$before = $inbox();
$r = MailboxRunner::run($box());
\App\Cron\JobRunner::run('maintenance');
t('Status ok', 'ok', $r['status']);
t('Zwei erkannt, eine behalten', [2, 0, 1], [$r['observed'], $r['moved'], $r['kept']]);
t('INBOX unverändert (UIDs und Lesestatus)', $before, $inbox());
t('Keine Ordner angelegt', ['INBOX'], array_map(static fn (string $f): string => str_replace($spec, '', $f), imap_list($c, $spec, '*')));
t('Protokolleintrag je Mail', ['kept', 'observed', 'observed'], array_column(DB::fetchAll('SELECT action FROM spam_log ORDER BY action'), 'action'));
t('Nichts gelernt', 0, (int) $box()['trained_spam']);

echo "== Whitelist nur mit Nachweis ==\n";
\App\Spam\RuleRepository::create(['kind' => 'whitelist', 'pattern' => 'chef@spam.test', 'field' => 'from_email', 'scope' => 'global', 'points' => 0, 'hard' => 0]);
$received = "Received: from out.spam.test (out.spam.test [93.184.216.34]) by mx.example.org with ESMTP; " . date('r') . "\r\n";
$put('chef@spam.test', 'gefaelscht', $received);
$put('chef@spam.test', 'belegt', "Authentication-Results: mx.example.org; dkim=pass header.d=spam.test\r\n" . $received);
$action = static fn (string $subject): string => (string) DB::fetchValue('SELECT action FROM spam_log WHERE subject = ? ORDER BY id DESC LIMIT 1', [$subject]);
Settings::set('whitelist_require_auth', '1');
MailboxRunner::run($box());
t('Ohne Nachweis trotz Whitelist erkannt', 'observed', $action('gefaelscht'));
t('Mit Nachweis durchgelassen', 'kept', $action('belegt'));
Settings::set('whitelist_require_auth', '0');
$put('chef@spam.test', 'ohne-pflicht', $received);
MailboxRunner::run($box());
t('Ohne Haken gilt die Whitelist wie bisher', 'kept', $action('ohne-pflicht'));

echo "== Bayes-Rotation ==\n";
$bayes = new \App\Spam\CustomBackend($id);
$bayes->learn('einmaliges wort und wort', true);
$tokens = static fn (): array => DB::fetchAll('SELECT token, spam_count, ham_count FROM bayes_tokens WHERE mailbox_id = ? ORDER BY token', [$id]);
$learned = $tokens();
foreach (range(1, 8) as $i) { $bayes->rotate(); }
t('Gelerntes bleibt nach acht Wartungsläufen', $learned, $tokens());

echo "== SMTP-Vorgaben ==\n";
Settings::set('smtp.global.host', 'smtp.global.test'); Settings::set('smtp.global.port', '587'); Settings::set('smtp.global.encryption', 'tls');
$smtp = \App\Report\DailyReport::smtpConfig($box());
t('Ohne eigenen Server gelten die globalen Werte', ['smtp.global.test', 587, 'tls'], [$smtp['host'], $smtp['port'], $smtp['encryption']]);
$smtp = \App\Report\DailyReport::smtpConfig(['smtp_host' => 'smtp.eigen.test', 'smtp_port' => 465, 'smtp_encryption' => 'ssl'] + $box());
t('Eigener Server mit eigenen Werten', ['smtp.eigen.test', 465, 'ssl'], [$smtp['host'], $smtp['port'], $smtp['encryption']]);

echo "== Tagesbericht ==\n";
DB::execute('UPDATE mailboxes SET report_enabled = 1, report_hour = 0, last_report_at = NOW() WHERE id = ?', [$id]);
$run = \App\Cron\JobRunner::run('daily-report');
t('Lauf ok, gerade gesendeter Bericht nicht erneut', [true, 0], [$run['ok'], preg_match_all('/[1-9]\d* Report/', $run['summary'])]);

echo "== Verlernen bei Korrektur ==\n";
DB::execute('DELETE FROM bayes_tokens'); DB::execute('UPDATE mailboxes SET trained_spam = 0, trained_ham = 0 WHERE id = ?', [$id]);
$processor = new \App\Spam\SpamProcessor($box());
$mail = \App\Imap\MessageNormalizer::normalize(\App\Imap\HeaderParser::parse("From: <a@b.test>\r\nSubject: Angebot\r\nMessage-ID: <lern@x>\r\n\r\n"), ['plain' => 'bonus casino gratis']);
$marked = \App\Imap\MessageNormalizer::normalize(\App\Imap\HeaderParser::parse("From: <a@b.test>\r\nSubject: [SPAM] Angebot\r\nMessage-ID: <lern@x>\r\n\r\n"), ['plain' => 'bonus casino gratis']);
$learn = static fn (\App\Imap\NormalizedMessage $m, bool $spam): bool => \App\Spam\Training::learn($processor, $id, $m, $spam);
$state = static fn (): array => [(int) $box()['trained_spam'], (int) $box()['trained_ham'], (int) DB::fetchValue('SELECT COALESCE(SUM(spam_count),0) FROM bayes_tokens'), (int) DB::fetchValue('SELECT COALESCE(SUM(ham_count),0) FROM bayes_tokens')];
$learn($mail, true); $learn($marked, true);
t('Zweimal dieselbe Mail zählt einmal', [1, 0, 4, 0], $state());
$learn($marked, false);
t('Korrektur nimmt Spam vollständig zurück', [0, 1, 0, 4], $state());

echo "== Eigene Regeln ohne Blacklisten ==\n";
DB::execute('UPDATE mailboxes SET use_blacklists = 0, use_bayes = 0 WHERE id = ?', [$id]);
$put('y@spam.test', 'ohne-listen');
MailboxRunner::run($box());
t('Regel greift trotzdem', 'observed', $action('ohne-listen'));

echo "== Zeitplan ==\n";
Settings::set('schedule.auto', '1');
// Lists and rules count as done, so that the test loads nothing from the network.
foreach (['update-lists', 'update-rules'] as $job) { \App\Cron\WebCron::writeHeartbeat($job, ['timestamp' => time(), 'ok' => true]); }
Settings::set('schedule.maintenance.since', '1');
@unlink(\App\Cron\WebCron::heartbeatFile('maintenance')); // Run from the observation test
t('Wartung ist fällig', 'maintenance', \App\Cron\Scheduler::nextDue(time()));
$run = \App\Cron\JobRunner::run('cron');
t('Hauptlauf erledigt Bericht und Wartung mit', [true, 1, 1], [$run['ok'], count(preg_grep('/^daily-report: /', $run['lines'])), count(preg_grep('/^maintenance: /', $run['lines']))]);
t('Danach nichts mehr fällig', null, \App\Cron\Scheduler::nextDue(time()));
Settings::set('schedule.auto', '0');
t('Abgeschaltet: nur der Hauptlauf', 1, count(\App\Cron\JobRunner::run('cron')['lines']));

echo "== Warum und Auswertung ==\n";
$detail = json_decode((string) DB::fetchValue('SELECT detail FROM spam_log WHERE subject = ?', ['ohne-listen']), true);
t('Anteile je Verfahren gespeichert', ['bayes', 'heuristic', 'blacklist', 'dnsbl', 'sa', 'live'], array_keys($detail['evidence'] ?? []));
$key = (string) DB::fetchValue('SELECT mail_key FROM spam_log WHERE subject = ?', ['ohne-listen']);
DB::execute("INSERT INTO spam_log (mailbox_id, uid, action, mail_key) VALUES (?, 1, 'released', ?)", [$id, $key]);
$stats = \App\Support\Statistics::collect(30, $id);
t('Freigabe zählt als Fehlerkennung', [1, true], [$stats['wrong_spam'], isset($stats['wrong']['regeln'])]);

echo "== Notfallpostfach ==\n";
Settings::set('admin.email', ''); Settings::set(\App\Security\EmergencyMailbox::SETTING, (string) $id);
\App\Security\Auth::setPassword('ein-langes-testpasswort');
t('Ohne E-Mail-Adresse anforderbar', true, \App\Security\Recovery::request('127.0.0.1')['ok']);
DB::execute('UPDATE emergency_requests SET available_at = ?', [date('Y-m-d H:i:s', time() - 60)]);
\App\Cron\JobRunner::run('cron');
$mail = array_values(preg_grep('/Notfall|emergency/i', array_map(static fn (string $s): string => (string) iconv_mime_decode($s, 0, 'UTF-8'), array_keys($inbox()))));
t('Link liegt im Posteingang', 1, count($mail));
t('Anforderung als zugestellt markiert', 'sent', DB::fetchValue('SELECT status FROM emergency_requests'));
MailboxRunner::run($box());
t('Der Filter lässt die Notfallmail liegen', 'skipped', (string) DB::fetchValue('SELECT action FROM spam_log ORDER BY id DESC LIMIT 1'));

echo "== Listen-Regeln ==\n";
$rules = tempnam('/tmp', 'sa') . '.d'; mkdir($rules);
file_put_contents("$rules/t.cf", "enlist_addrlist (BANKS) *@bank.example *@*.bank.example\nenlist_uri_host (TLDS) icu !gut.icu\n"
    . "header A eval:check_from_in_list('BANKS')\nscore A 1\nheader B eval:check_uri_host_listed('TLDS')\nscore B 2\nheader C eval:check_replyto_in_list('BANKS')\nscore C 4\n");
$parser = new \App\Spam\SA\ConfigParser([], '4.000004'); $parser->parseFile("$rules/t.cf");
$engine = new \App\Spam\SA\Engine($parser);
$score = static fn (string $head, array $links = []): float => (float) $engine->check(\App\Imap\MessageNormalizer::normalize(\App\Imap\HeaderParser::parse($head . "Subject: x\r\n\r\n"), ['plain' => implode(' ', $links) ?: 'x']))['score'];
t('Absender in Adressliste', 1.0, $score("From: <a@mail.bank.example>\r\n"));
t('Reply-To in Adressliste', 4.0, $score("From: <a@x.test>\r\nReply-To: <b@bank.example>\r\n"));
t('Link-Host unter gelisteter Endung', 2.0, $score("From: <a@x.test>\r\n", ['http://shop.boese.icu/a']));
t('Ausnahme mit Ausrufezeichen', 0.0, $score("From: <a@x.test>\r\n", ['http://www.gut.icu/a']));

echo "== Zeitzone ==\n";
t('NOW() der Datenbank und date() von PHP stimmen überein', true, abs(strtotime((string) DB::fetchValue('SELECT NOW()')) - time()) < 5);

if (DB::isSqlite()) {
    echo "== SQLite ==\n";
    t('WAL-Modus', 'wal', DB::fetchValue('PRAGMA journal_mode'));
    t('Fremdschlüssel aktiv', 1, (int) DB::fetchValue('PRAGMA foreign_keys'));
    \App\Config\Settings::set('e2e.upsert', 'a'); \App\Config\Settings::set('e2e.upsert', 'b');
    t('Einfügen oder aktualisieren', 'b', DB::fetchValue("SELECT `value` FROM `settings` WHERE `key` = 'e2e.upsert'"));
    DB::execute("UPDATE `settings` SET `updated_at` = '2000-01-01 00:00:00' WHERE `key` = 'e2e.upsert'");
    DB::execute("UPDATE `settings` SET `value` = 'c' WHERE `key` = 'e2e.upsert'");
    t('updated_at wird nachgeführt', date('Y'), substr((string) DB::fetchValue("SELECT `updated_at` FROM `settings` WHERE `key` = 'e2e.upsert'"), 0, 4));
    DB::execute("DELETE FROM `settings` WHERE `key` = 'e2e.upsert'");
}

echo "== Fehlerpause ==\n";
$encrypt = static fn (string $p): int => DB::execute('UPDATE mailboxes SET imap_password_enc = ? WHERE id = ?', [\App\Security\Crypto::encrypt($p, "imap:$id"), $id]);
$encrypt('falsch');
t('Falsches Passwort: Fehler', 'error', MailboxRunner::run($box())['status']);
$failedAt = (string) $box()['login_failed_at'];
t('Fehler am Postfach gespeichert', [true, true], [$failedAt !== '', (string) $box()['login_error'] !== '']);
$encrypt('pass');
t('Cron versucht es heute nicht erneut', 'paused', MailboxRunner::run($box())['status']);
t('Am nächsten Tag wieder', false, \App\Support\MailboxErrors::paused($box(), 'login', time() + 86400));
t('Manuell möglich und hebt die Pause auf', ['ok', null], [MailboxRunner::run($box(), ['manual' => true])['status'], $box()['login_failed_at']]);

$owner = \App\Security\Users::create('pause' . $id, 'p@example.net');
DB::execute("UPDATE users SET email_verified_at = NOW() WHERE id = ?", [$owner]);
DB::execute("UPDATE mailboxes SET user_id = ?, report_enabled = 1, report_hour = 0, last_report_at = NULL, smtp_host = 'smtp.gibt-es-nicht.invalid' WHERE id = ?", [$owner, $id]);
\App\Cron\JobRunner::run('daily-report');
t('Fehlversand am Postfach gespeichert', true, $box()['send_failed_at'] !== null);
DB::execute("UPDATE mailboxes SET send_error = 'merker' WHERE id = ?", [$id]);
\App\Cron\JobRunner::run('daily-report');
t('Kein zweiter Versand am selben Tag', 'merker', $box()['send_error']);
t('Nur der Versandfehler wird angezeigt', 1, count(\App\Support\MailboxErrors::notices($box())));
DB::execute('UPDATE mailboxes SET user_id = 0, report_enabled = 0 WHERE id = ?', [$id]);

echo "== Postfach löschen ==\n";
$mails = count($inbox());
t('Gelöscht', true, \App\Support\MailboxRemover::delete($id));
$left = 0;
foreach (['mailboxes' => 'id', 'spam_log' => 'mailbox_id', 'bayes_tokens' => 'mailbox_id', 'learned_mails' => 'mailbox_id'] as $table => $column) {
    $left += (int) DB::fetchValue("SELECT COUNT(*) FROM $table WHERE $column = ?", [$id]);
}
t('Keine Daten übrig', 0, $left);
t('Mails auf dem Server unberührt', $mails, count($inbox()));

echo $fail === 0 ? "ALLES BESTANDEN\n" : "$fail FEHLGESCHLAGEN\n";
exit($fail === 0 ? 0 : 1);
