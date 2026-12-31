#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Creates test mails for commissioning and sends them to the test mailbox.
 *
 * Usage:  php bin/make-test-mails.php <mailbox_id> [number_spam] [number_ham]
 *
 * The generated spam mails deliberately contain typical features
 * (missing SPF/DKIM cannot be simulated – so the patterns work on header
 * level: differing Reply-To, short URL, keywords, HTML only).
 * To keep the evaluation traceable, every test mail carries the marker
 * [TEST-SPAM] or [TEST-HAM] in its subject.
 */

require __DIR__ . '/../src/bootstrap.php';

use App\Config\Database;
use App\Report\DailyReport;
use App\Support\Logger;

Logger::channel('test');

$mailboxId = (int) ($argv[1] ?? 0);
$spamCount = (int) ($argv[2] ?? 20);
$hamCount = (int) ($argv[3] ?? 20);

if ($mailboxId <= 0) {
    echo "Aufruf: php bin/make-test-mails.php <mailbox_id> [spam] [ham]\n";
    exit(1);
}

$mailbox = Database::fetchOne('SELECT * FROM `mailboxes` WHERE `id` = ?', [$mailboxId]);
if ($mailbox === null) {
    echo \App\Support\Lang::t('x.mailbox_not_found_2', "Mailbox not found.\n");
    exit(1);
}

$recipient = (string) $mailbox['imap_username'];
$smtp = DailyReport::smtpConfig($mailbox);

$spamSubjects = [
    'Ihr Gewinn wartet – kostenloses Casino Bonusangebot',
    'Dringend: Ihr Konto wurde gesperrt, jetzt verifizieren',
    'Billige Medikamente ohne Rezept – diskret bestellen',
    'Krypto-Gewinn 5.000 USD – einfach investieren',
    'Letzte Chance: 70 % Rabatt auf Luxusuhren',
    'Ihr Passwort zurücksetzen – sonst Zugang verloren',
    'Exklusive Werbung für Damen und Herren ab 18',
    'Gratis Download: PDF Rechnung 2026',
];

$hamSubjects = [
    'Re: Termin am Donnerstag',
    'Rechnung 2026-4711',
    'Bericht vom Teammeeting',
    'Frage zu Projekt Phoenix',
    'Angebot über Dienstleistungen',
    'Wartungsfenster am Wochenende',
    'Einladung zum Workshop',
    'Rückfrage zur Lieferung',
];

$spamBodies = [
    "Sehr geehrte Damen und Herren,\n\nsie haben gewonnen! Klicken Sie hier: http://bit.ly/x9f2\n\nIhr Bonus wartet.",
    "Achtung: Ihr Konto wurde gesperrt. Bitte verifizieren Sie Ihre Daten sofort: http://192.168.44.7/login\n\nIhr Passwort zurücksetzen",
    "Klicken Sie auf https://www.spam.example.tld/gewinn um Ihr Gewinnspiel einzureichen.",
];

$hamBodies = [
    "Hallo,\n\nanbei die angeforderten Unterlagen. Bitte gib mir kurz Bescheid, ob das so passt.\n\nViele Grüße",
    "Hallo,\n\nwenn das so klappt, buchen wir den Termin. Bis dann.\n\nLiebe Grüße",
];

$sent = 0;
$failed = 0;

for ($i = 0; $i < $spamCount; $i++) {
    $subject = '[TEST-SPAM] ' . $spamSubjects[$i % count($spamSubjects)];
    $body = $spamBodies[$i % count($spamBodies)];

    $html = '<html><body><p>' . nl2br(htmlspecialchars($body, ENT_QUOTES)) . '</p>'
        . '<div style="display:none">Bonus gewinnen kostenlos gratisrabatt</div>'
        . '<p>Reply-To: werbung@spam.example.tld</p></body></html>';

    if (\App\Support\Mailer::send($recipient, $subject, $html, $body, $smtp, false)) {
        $sent++;
    } else {
        $failed++;
    }
}

for ($i = 0; $i < $hamCount; $i++) {
    $subject = '[TEST-HAM] ' . $hamSubjects[$i % count($hamSubjects)];
    $body = $hamBodies[$i % count($hamBodies)];

    $html = '<html><body><p>' . nl2br(htmlspecialchars($body, ENT_QUOTES)) . '</p></body></html>';

    if (\App\Support\Mailer::send($recipient, $subject, $html, $body, $smtp, false)) {
        $sent++;
    } else {
        $failed++;
    }
}

printf("%d Testmails verschickt, %d fehlgeschlagen.\n", $sent, $failed);
printf(\App\Support\Lang::t('x.recipient_s', "Recipient: %s\n"), $recipient);
exit($failed > 0 ? 1 : 0);
