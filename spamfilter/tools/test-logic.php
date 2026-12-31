<?php

declare(strict_types=1);

/**
 * Logic tests without a database.
 *
 * Usage:  php tools/test-logic.php
 *
 * Tested are the core functions that are hard to check in live operation: TOTP
 * core computation, encryption, wildcard patterns, CIDR check, URL
 * normalisation, mail normalisation, tokenisation and the scoring fusion
 * (against the examples from the project plan).
 */

// Test key for the encryption tests. Has to be set BEFORE the first
// Config::load() – and that already happens in bootstrap.php.
putenv('APP_ENCRYPTION_KEY=' . base64_encode(str_repeat("\x42", 32)));

require __DIR__ . '/../src/bootstrap.php';

use App\Blacklist\CidrSet;
use App\Blacklist\UrlMatcher;
use App\Config\Config;
use App\Cron\WebCron;
use App\Imap\ImapConfig;
use App\Imap\ImapDriver;
use App\Imap\ImapService;
use App\Imap\MessageNormalizer;
use App\Imap\MiniImapClient;
use App\Imap\NativeDriver;
use App\Security\Crypto;
use App\Security\Totp;
use App\Spam\CustomBackend;
use App\Spam\InPlaceMarker;
use App\Spam\PatternMatcher;
use App\Spam\SpamDecision;
use App\Spam\SubjectMarker;
use App\Support\CleanupChecklist;
use App\Support\MessageActions;
use App\Support\Page;

/**
 * Test double: an IMAP server in memory.
 *
 * It allows checking actions that rewrite a message (setting/removing the prefix)
 * without needing a real server.
 */
final class FakeImapDriver implements ImapDriver
{
    public function fetchSource(int $uid, int $maxBytes = 512000): string
    {
        return substr($this->folders[$this->selected][$uid]['raw'] ?? '', 0, $maxBytes);
    }

    /** @var array<string,array<int,array{raw:string,flags:array<int,string>}>> */
    public array $folders = [];

    public string $selected = 'INBOX';

    public string $lastAppend = '';

    /** @var array<int,string> */
    public array $calls = [];

    private int $nextUid = 100;

    public function __construct(string $subject = 'Hallo')
    {
        $this->folders['INBOX'] = [
            7 => [
                'raw'   => "Subject: " . $subject . "\r\nMessage-ID: <a@example.org>\r\n\r\nText der Nachricht\r\n",
                'flags' => ['\Seen'],
            ],
        ];
    }

    public function connect(ImapConfig $config): void
    {
    }

    public function close(): void
    {
    }

    public function isConnected(): bool
    {
        return true;
    }

    public function selectFolder(string $folder): void
    {
        $this->selected = $folder;
        $this->calls[] = 'select:' . $folder;
    }

    public function listFolders(): array
    {
        return array_keys($this->folders);
    }

    public function folderDelimiter(): string
    {
        return '.';
    }

    public function createFolder(string $name): bool
    {
        $this->folders[$name] = [];

        return true;
    }

    public function folderExists(string $name): bool
    {
        return isset($this->folders[$name]);
    }

    public function searchUids(string $criteria, int $limit = 0): array
    {
        return array_keys($this->folders[$this->selected] ?? []);
    }

    public function fetchHeader(int $uid): array
    {
        return ['subject' => 'Hallo', 'from_addr' => 'absender@example.org'];
    }

    public function fetchBody(int $uid, int $maxBytes = 100000): array
    {
        return [
            'plain'            => 'Text der Nachricht',
            'html'             => '',
            'has_text'         => true,
            'has_html'         => false,
            'charset'          => 'UTF-8',
            'attachment_count' => 0,
            'encrypted'        => false,
            'size'             => 18,
        ];
    }

    public function fetchRaw(int $uid): array
    {
        $message = $this->folders[$this->selected][$uid] ?? null;

        return [
            'raw'          => (string) ($message['raw'] ?? ''),
            'internaldate' => null,
            'seen'         => true,
            'message_id'   => '<a@example.org>',
        ];
    }

    /** @var array<int,int> */
    public array $internalDates = [];

    public ?int $uidValidity = null;

    public function uidValidity(): ?int
    {
        return $this->uidValidity;
    }

    public function fetchInternalDate(int $uid): ?int
    {
        return $this->internalDates[$uid] ?? null;
    }

    public function moveMessage(int $uid, string $folder): bool
    {
        $message = $this->folders[$this->selected][$uid] ?? null;
        if ($message === null) {
            return false;
        }
        $this->folders[$folder][$this->nextUid] = $message;
        unset($this->folders[$this->selected][$uid]);
        $this->calls[] = 'move:' . $folder;

        return true;
    }

    public function deleteMessages(array $uids): int
    {
        $count = 0;
        foreach ($uids as $uid) {
            if (isset($this->folders[$this->selected][$uid])) {
                unset($this->folders[$this->selected][$uid]);
                $count++;
            }
        }

        return $count;
    }

    public function appendMessage(string $folder, string $rawMessage, array $flags = [], ?string $internalDate = null): bool
    {
        $this->lastAppend = $rawMessage;
        $uid = $this->nextUid++;
        $this->folders[$folder][$uid] = ['raw' => $rawMessage, 'flags' => $flags];
        $this->calls[] = 'append:' . $folder;

        return true;
    }

    public function countMessages(): int
    {
        return count($this->folders[$this->selected] ?? []);
    }

    public function fetchFlags(int $uid): array
    {
        return $this->folders[$this->selected][$uid]['flags'] ?? [];
    }

    public function setFlags(int $uid, array $flags): bool
    {
        if (isset($this->folders[$this->selected][$uid])) {
            $this->folders[$this->selected][$uid]['flags'] = $flags;
        }

        return true;
    }

    public function quota(): ?array
    {
        return null;
    }
}

$passed = 0;
$failed = 0;

/**
 * @param mixed $expected
 * @param mixed $actual
 */
function check(string $name, $expected, $actual): void
{
    global $passed, $failed;

    $ok = $expected === $actual;
    if ($ok) {
        $passed++;
        printf("  OK    %-58s\n", $name);

        return;
    }

    $failed++;
    printf("  FEHL  %-58s erwartet: %s, erhalten: %s\n", $name, var_export($expected, true), var_export($actual, true));
}

function checkTrue(string $name, bool $value): void
{
    check($name, true, $value);
}

echo "== TOTP (RFC 6238) ==\n";
checkTrue('Testvektoren stimmen überein', Totp::selfTest());
check('6-stelliger Code hat 6 Zeichen', 6, strlen(Totp::currentCode('JBSWY3DPEHPK3PXP')));
check('Base32 kodiert korrekt', 'MZXW6YTBOI======', Totp::base32Encode('foobar'));
check('Base32 dekodiert korrekt', 'foobar', Totp::base32Decode('MZXW6YTBOI======'));

echo "\n== Verschlüsselung (AES-256-GCM) ==\n";
$cipher = Crypto::encrypt('Hallo Welt', 'imap:1');
check('Roundtrip mit AAD', 'Hallo Welt', Crypto::decrypt($cipher, 'imap:1'));
checkTrue('Falsches AAD schlägt fehl', Crypto::tryDecrypt($cipher, 'imap:2') === null);
checkTrue('Zweites Chiffretext ist anders', Crypto::encrypt('Hallo Welt', 'imap:1') !== $cipher);

echo "\n== Wildcard-Muster ==\n";
check('*@gmx.de trifft info@gmx.de', true, PatternMatcher::matches('*@gmx.de', 'info@gmx.de'));
check('*@gmx.de trifft NICHT info@gmx.de.evil.tld', false, PatternMatcher::matches('*@gmx.de', 'info@gmx.de.evil.tld'));
check('*@gmx.de trifft xinfo@gmx.de', true, PatternMatcher::matches('*@gmx.de', 'xinfo@gmx.de'));
check('*@*.gmx.de trifft a@shop.gmx.de', true, PatternMatcher::matches('*@*.gmx.de', 'a@shop.gmx.de'));
check('*@*.gmx.de trifft NICHT a@gmx.de', false, PatternMatcher::matches('*@*.gmx.de', 'a@gmx.de'));
check('% ist identisch mit *', true, PatternMatcher::matches('%@gmx.de', 'info@gmx.de'));
check('_ ist literal, kein Platzhalter', false, PatternMatcher::matches('info_kunde@example.org', 'infoXkunde@example.org'));
check('_ als literal trifft exakt', true, PatternMatcher::matches('info_kunde@example.org', 'info_kunde@example.org'));
check('? trifft genau ein Zeichen', true, PatternMatcher::matches('ab?@gmx.de', 'abc@gmx.de'));
check('? trifft nicht zwei Zeichen', false, PatternMatcher::matches('ab?@gmx.de', 'abcd@gmx.de'));
check('Gross-/Kleinschreibung egal', true, PatternMatcher::matches('*@GMX.DE', 'info@gmx.de'));
check('Escaping macht Platzhalter literal', true, PatternMatcher::matches('a\\*b@gmx.de', 'a*b@gmx.de'));
check('Spezifitaet exakte Adresse', 100, PatternMatcher::specificity('info@gmx.de'));
check('Spezifitaet Adressmuster', 80, PatternMatcher::specificity('info@*.gmx.de'));
check('Spezifitaet Adressmuster mit lokalem Teil', 80, PatternMatcher::specificity('info-*@gmx.de'));
check('*@gmx.de ist exakte Domain (wie gmx.de)', 60, PatternMatcher::specificity('*@gmx.de'));
check('Spezifitaet exakte Domain', 60, PatternMatcher::specificity('gmx.de'));
check('Spezifitaet Domainmuster', 40, PatternMatcher::specificity('*@*.gmx.de'));
check('Spezifitaet Domainmuster ohne @', 40, PatternMatcher::specificity('*.gmx.de'));
check('Spezifitaet exakte Domain ohne @', 60, PatternMatcher::specificity('gmx.de'));
check('%@gmx.de wie *@gmx.de', 60, PatternMatcher::specificity('%@gmx.de'));
check('*@gmx.* ist Domainmuster', 40, PatternMatcher::specificity('*@gmx.*'));
check('Domainmuster wird fuer from_email ergaenzt', '*@gmx.de', PatternMatcher::patternForField('gmx.de', 'from_email'));
check('Adressmuster bleibt fuer from_email', '*@gmx.de', PatternMatcher::patternForField('*@gmx.de', 'from_email'));
check('Adressmuster wird fuer from_domain reduziert', 'gmx.de', PatternMatcher::patternForField('*@gmx.de', 'from_domain'));
check('Domainregel ohne @ trifft Adresse', true, PatternMatcher::matches(PatternMatcher::patternForField('gmx.de', 'from_email'), 'info@gmx.de'));
check('Betreffmuster bleibt unveraendert', 'Meldung an YouTube', PatternMatcher::patternForField('Meldung an YouTube', 'subject'));
check('Betreffregel trifft Teiltext', true, PatternMatcher::matches(PatternMatcher::patternForField('Meldung an YouTube', 'subject'), "Danke fuer deine Meldung an YouTube\r\n", false));
check('Textmuster bleibt unveraendert', 'ohne Aufwand', PatternMatcher::patternForField('ohne Aufwand', 'body'));
check('Ungueltiges Muster wird erkannt', false, PatternMatcher::isValid(''));

echo "\n== CIDR-Pruefung (Spamhaus DROP) ==\n";
$set = new CidrSet(['1.10.16.0/20', '192.42.116.0/24', '10.0.0.0/8']);
check('IP im Netzwerk', true, $set->contains('1.10.20.5'));
check('IP ausserhalb', false, $set->contains('1.11.20.5'));
check('IP im zweiten Netzwerk', true, $set->contains('192.42.116.9'));
check('private IP passt nicht', false, $set->contains('192.168.1.1'));
check('ungueltige IP', false, $set->contains('keine-ip'));

echo "\n== URL-Normalisierung ==\n";
check('www wird entfernt', 'https://example.org/pfad', UrlMatcher::normalize('https://www.example.org/pfad/'));
check('Tracking-Parameter entfallen', 'https://example.org/pfad?id=7', UrlMatcher::normalize('https://example.org/pfad?utm_source=x&id=7'));
check('Nur Tracking-Parameter => keine Query', 'https://example.org/pfad', UrlMatcher::normalize('https://example.org/pfad?utm_source=x&utm_medium=y'));
check('Query ohne Tracking bleibt', 'https://example.org/p?id=7', UrlMatcher::normalize('https://example.org/p?id=7&utm_medium=y'));
check('kein Schema', '', UrlMatcher::normalize('example.org'));
check('Host wird geparst', 'example.org', UrlMatcher::host('https://www.example.org/x'));

echo "\n== Mail-Normalisierung ==\n";
$header = [
    'uid' => 42,
    'subject' => 'Ihr Angebot',
    'from' => 'Absender <info@example.org>',
    'from_addr' => 'info@example.org',
    'from_domain' => 'example.org',
    'return_path_domain' => 'example.org',
    'reply_to_domain' => 'example.org',
    'date' => 'Mon, 21 Dec 2026 10:00:00 +0100',
    'sent_at' => 1795250400,
    'received_spf' => 'fail (example.org: domain of info does not designate 1.2.3.4)',
    'auth_results' => 'mx.example.org; spf=fail smtp.mailfrom=example.org; dkim=pass header.d=example.org; dmarc=fail',
    'x_mailer' => 'SomeMailer 1.0',
    'headers' => ['received' => ['from mail.example.net (unknown [93.184.216.34])']],
    'raw' => '',
];
$body = [
    'plain' => "Hallo,\n\nhier ist das Angebot.\n\n> Zitat einer vorherigen Nachricht\nMehr Text.\n\n-- \nMax Mustermann",
    'html' => '<div class="preheader">Sehen Sie dieses Angebot</div><p>Hallo</p><a href="https://example.org/angebot">Zum Angebot</a>',
    'has_text' => true,
    'has_html' => true,
    'charset' => 'UTF-8',
    'attachment_count' => 2,
    'encrypted' => false,
    'size' => 120,
];
$message = MessageNormalizer::normalize($header, $body);
check('UID uebernommen', 42, $message->uid);
check('Absenderdomain', 'example.org', $message->fromDomain);
check('SPF uebernommen', true, str_contains($message->receivedSpf, 'fail'));
check('Zitatzeile entfernt', false, str_contains($message->text, 'Zitat einer vorherigen'));
check('Signatur nach -- entfernt', false, str_contains($message->text, 'Max Mustermann'));
check('Textanfang erhalten', true, str_contains($message->text, 'hier ist das Angebot'));
check('Preheader erkannt', 'Sehen Sie dieses Angebot', $message->preheader);
check('Link erkannt', true, in_array('https://example.org/angebot', $message->links, true));
check('Linkdomain erkannt', true, in_array('example.org', $message->linkDomains, true));
check('Anhangszahl', 2, $message->attachmentCount);
check('Absender-IP aus dem Received-Header', '93.184.216.34', $message->senderIp());

echo "\n== Tokenisierung (eigenes Bayes) ==\n";
$tokens = CustomBackend::tokenize('Kostenloser Gewinn! Jetzt Gewinnen http://example.org');
checkTrue('Token vorhanden', in_array('kostenloser', $tokens, true));
checkTrue('URL-Token wird aufgenommen', in_array('http', $tokens, true));
checkTrue('Ziffern bleiben im Token', in_array('100', CustomBackend::tokenize('Sonderpreis 100 Euro'), true));
check('Leere Eingabe liefert nichts', [], CustomBackend::tokenize('   '));

echo "\n== Bayes (custom): Wahrscheinlichkeitsberechnung ==\n";
$spamOnly = CustomBackend::probabilityFromCounts(
    ['gewinnspiel', 'gewinnspiel'],
    ['gewinnspiel' => [20, 0]],
    20, 20, 10,
    15, 15
);
$hamOnly = CustomBackend::probabilityFromCounts(
    ['rechnung', 'rechnung'],
    ['rechnung' => [0, 20]],
    20, 20, 10,
    15, 15
);
$unseen = CustomBackend::probabilityFromCounts(
    ['neutralwort'],
    [],
    20, 20, 10,
    15, 15
);
checkTrue('Spam-Token hebt Wahrscheinlichkeit', $spamOnly > 0.5);
checkTrue('Ham-Token senkt Wahrscheinlichkeit', $hamOnly < 0.5);
checkTrue('Unbekanntes Token bleibt nahe Prior', abs($unseen - 0.5) < 0.05);
checkTrue('Spam-Token > Ham-Token', $spamOnly > $hamOnly);
checkTrue('Wahrscheinlichkeit bleibt in [0,1]', $spamOnly >= 0.0 && $spamOnly <= 1.0);
checkTrue('Leere Tokenliste ergibt 0', CustomBackend::probabilityFromCounts([], [], 10, 10, 5, 5, 5) === 0.0);
checkTrue('Mehr Spam-Token als Ham-Token wirkt staerker', $spamOnly > $unseen);
checkTrue('Prior beruecksichtigt Klassenverhaeltnis', CustomBackend::probabilityFromCounts(
    ['unbekannt'], [], 10, 10, 5, 60, 3
) > 0.5);
check('Mittelung ist reihenfolgeunabhaengig', true,
    CustomBackend::probabilityFromCounts(
        ['gewinn', 'rechnung'],
        ['gewinn' => [20, 0], 'rechnung' => [0, 20]],
        20, 20, 10,
        15, 15
    ) === CustomBackend::probabilityFromCounts(
        ['rechnung', 'gewinn'],
        ['gewinn' => [20, 0], 'rechnung' => [0, 20]],
        20, 20, 10,
        15, 15
    )
);

echo "\n== HeaderParser: mehrfache Header ==\n";
$rawHeaders = "Received: from a.example [10.0.0.1] by mx1; Mon, 21 Dec 2026 10:00:00 +0100\r\n"
    . "Received: from b.example [1.2.3.4] by mx2; Mon, 21 Dec 2026 09:59:00 +0100\r\n"
    . "From: Absender <info@example.org>\r\n"
    . "Subject: =?UTF-8?B?R3LDtsOfZQ==?=\r\n"
    . "Authentication-Results: mx2; spf=pass smtp.mailfrom=example.org\r\n"
    . "\thost:example.org\r\n\r\nBody";
$parsedHeaders = \App\Imap\HeaderParser::split($rawHeaders);
check('Received als Liste erhalten', true, is_array($parsedHeaders['received'] ?? null));
check('Beide Received-Eintraege vorhanden', 2, is_array($parsedHeaders['received'] ?? null) ? count($parsedHeaders['received']) : 0);
check('Reihenfolge der Received-Header bleibt', true, isset($parsedHeaders['received'][0]) && str_contains((string) $parsedHeaders['received'][0], 'a.example'));
check('Einzelner Header bleibt String', true, is_string($parsedHeaders['subject'] ?? null));
check('Fortsetzungszeile wird angehaengt', true, str_contains((string) ($parsedHeaders['authentication-results'] ?? ''), 'host:example.org'));
$parsedMessage = \App\Imap\HeaderParser::parse($rawHeaders, 9);
check('Absenderdomain geparst', 'example.org', $parsedMessage['from_domain']);
check('Subject dekodiert', 'Größe', $parsedMessage['subject']);
check('Private IP wird übersprungen', '1.2.3.4', \App\Imap\MessageNormalizer::normalize($parsedMessage, ['plain' => 'Text'])->senderIp());
$singleStringIp = \App\Imap\MessageNormalizer::normalize(
    array_merge($parsedMessage, ['headers' => ['received' => 'from x.example [93.184.216.34]']]),
    ['plain' => 'Text']
);
check('senderIp akzeptiert auch einzelnen String', '93.184.216.34', $singleStringIp->senderIp());

$ipOf = static fn (array $received): string => \App\Imap\MessageNormalizer::normalize(
    array_merge($parsedMessage, ['headers' => ['received' => $received]]), ['plain' => 'Text'])->senderIp();
check('Öffentliche IP hinter privater in derselben Zeile', '93.184.216.34', $ipOf(['from a [192.168.1.2] (helo [93.184.216.34])']));
check('Nur interne Adressen ergeben keine IP', '', $ipOf(['from a [10.223.144.67]', 'from b [127.0.0.1]']));

echo "\n== ImapService: uidsSince filtert korrekt ==\n";
$fakeUid = new FakeImapDriver();
$fakeUid->folders['INBOX'] = [7 => ['raw' => '', 'flags' => []], 8 => ['raw' => '', 'flags' => []], 12 => ['raw' => '', 'flags' => []]];
$serviceUid = new ImapService($fakeUid);
check('uidsSince(7) liefert nur 8 und 12', [8, 12], $serviceUid->uidsSince(7, 10));
check('uidsSince(12) liefert leer (kein alter Treffer)', [], $serviceUid->uidsSince(12, 10));
check('uidsSince(0) liefert alle UIDs', [7, 8, 12], $serviceUid->uidsSince(0, 10));
check('uidsSince respektiert Limit', [7, 8], $serviceUid->uidsSince(0, 2));
check('uidsSince(20) liefert leer', [], $serviceUid->uidsSince(20, 10));

echo "\n== MimeParser (PureDriver) ==\n";
$mime = \App\Imap\MimeParser::parse(
    "Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\nVorspann\r\n--b1\r\nContent-Type: multipart/alternative; boundary=b2\r\n\r\n"
    . "--b2\r\nContent-Type: text/plain; charset=ISO-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nGr=FC=DFe\r\n"
    . "--b2\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" . base64_encode('<p>Hallo</p>') . "\r\n--b2--\r\n"
    . "--b1\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment\r\n\r\nPDF\r\n--b1--\r\nNachspann\r\n"
);
check('Textteil dekodiert', 'Grüße', $mime['plain']);
check('HTML-Teil dekodiert', '<p>Hallo</p>', $mime['html']);
check('Anhang gezaehlt', 1, $mime['attachments']);
check('Nachricht ohne MIME-Header', 'nur Text', \App\Imap\MimeParser::parse("Subject: x\r\n\r\nnur Text")['plain']);

echo "\n== NativeDriver: Expunge-Verhalten ==\n";
$nativeSource2 = (string) file_get_contents(__DIR__ . '/../src/Imap/NativeDriver.php');
check('moveMessage expungt nach erfolgreichem Verschieben', true, str_contains($nativeSource2, 'expungeKeepingOthers([$uid])'));
check('deleteMessages expungt gezielt', true, str_contains($nativeSource2, 'expungeKeepingOthers($ids)'));
check('deleteMessages liefert Anzahl der geloeschten UIDs', true, str_contains($nativeSource2, 'return count($ids);'));
check('Fremde \\Deleted-Nachrichten werden geschuetzt', true, str_contains($nativeSource2, 'array_diff(array_map(\'intval\', $deleted), $keepUids)'));
check('Expunge-Schutz fragt Flags nicht je Nachricht ab', false, str_contains($nativeSource2, 'fetchFlags($candidate)'));

echo "\n== Heuristik: SPF softfail ==\n";
// checkAuthentication() needs no database and is called specifically, so that the
// test can run without a database connection (Settings).
$soft = MessageNormalizer::normalize([
    'subject' => 'Test',
    'from' => 'Absender <info@example.org>',
    'from_addr' => 'info@example.org',
    'from_domain' => 'example.org',
    'return_path_domain' => 'example.org',
    'reply_to_domain' => 'example.org',
    'received_spf' => 'softfail (example.org: domain of info does not designate 1.2.3.4 as permitted)',
    'auth_results' => 'spf=pass dkim=pass dmarc=pass',
    'headers' => ['received' => ['from mx.example.org [1.2.3.4]']],
], ['plain' => 'Ein völlig harmloser Text ohne Auffälligkeiten.']);
$scorer = new \App\Spam\HeuristicScorer();
$authMethod = new \ReflectionMethod(\App\Spam\HeuristicScorer::class, 'checkAuthentication');
$authMethod->setAccessible(true);
$authMethod->invoke($scorer, $soft);
$authPointsProp = new \ReflectionProperty(\App\Spam\HeuristicScorer::class, 'points');
$authPointsProp->setAccessible(true);
$authReasonsProp = new \ReflectionProperty(\App\Spam\HeuristicScorer::class, 'reasons');
$authReasonsProp->setAccessible(true);
check('SPF softfail bringt 2 Punkte', 2, (int) $authPointsProp->getValue($scorer));
check('SPF softfail wird als softfail bezeichnet', true, str_contains(json_encode($authReasonsProp->getValue($scorer), JSON_UNESCAPED_UNICODE) ?: '', 'SPF softfail'));

$hardFail = MessageNormalizer::normalize([
    'received_spf' => 'fail (example.org: domain of info does not designate 1.2.3.4 as permitted)',
    'auth_results' => 'spf=fail dkim=pass dmarc=fail',
    'from_domain' => 'example.org',
], ['plain' => 'Test']);
$scorerHard = new \App\Spam\HeuristicScorer();
$authMethod->invoke($scorerHard, $hardFail);
$hardReasons = (string) json_encode($authReasonsProp->getValue($scorerHard), JSON_UNESCAPED_UNICODE);
check('SPF fail bringt 4 Punkte', true, str_contains($hardReasons, 'SPF fehlgeschlagen') && (int) $authPointsProp->getValue($scorerHard) >= 4);

echo "\n== Blacklist: einzelne Quelle bleibt unter Schwelle ==\n";
$blSource = (string) file_get_contents(__DIR__ . '/../src/Spam/BlacklistChecker.php');
check('Einzelquellen-Deckel vorhanden', true, str_contains($blSource, 'points.single_source_max'));
check('Blacklist-Gesamtdeckel vorhanden', true, str_contains($blSource, 'points.blacklist_max'));
check('Einzelquelle wird auf 4 Punkte begrenzt (pBl < 0,80)', true, str_contains($blSource, '$points -= $onlySource - $singleMax'));

echo "\n== BayesClassifier: Backend-Namen normalisiert ==\n";
check('resolve() akzeptiert Grossschreibung und Leerraum', 'custom',
    \App\Spam\BayesClassifier::resolve('  CUSTOM ', 1)->name());
check('create() akzeptiert Grossschreibung', 'custom',
    \App\Spam\BayesClassifier::create('CUSTOM', 1)?->name());
check('create() unbekannter Name ergibt null', null,
    \App\Spam\BayesClassifier::create('unbekannt', 1));

echo "\n== Config: DB_DSN-Default vorhanden ==\n";
check('DB_DSN ist in den Defaults enthalten', true, array_key_exists('DB_DSN', Config::load()));

echo "\n== Scoring-Fusion (Beispiele aus dem Projektplan) ==\n";
check('Blacklist + DNSBL', 0.915, round(SpamDecision::fuse(0.0, 0.0, 0.83, 0.50), 3));
check('Bayes 0,95 + Heuristik 0,16', 0.958, round(SpamDecision::fuse(0.95, 0.16, 0.0, 0.0), 3));
check('Bayes allein', 0.85, round(SpamDecision::fuse(0.85, 0.0, 0.0, 0.0), 3));
check('Bayes 0,60 + Heuristik 0,08', 0.632, round(SpamDecision::fuse(0.60, 0.08, 0.0, 0.0), 3));
check('Domain-Blacklist allein', 0.50, round(SpamDecision::fuse(0.0, 0.0, 0.50, 0.0), 3));
check('Keine Evidenz', 0.0, SpamDecision::fuse(0.0, 0.0, 0.0, 0.0));
check('Alles', 1.0, SpamDecision::fuse(1.0, 1.0, 1.0, 1.0));
check('Werte werden begrenzt', 1.0, SpamDecision::fuse(1.5, 0.0, 0.0, 0.0));

echo "\n== Lernmodus: Betreff-Markierung ==\n";
$rawMail = "From: a@b.de\r\nTo: c@d.de\r\nSubject: Hallo Welt\r\n\r\nBody text.\r\n";
$markedMail = SubjectMarker::mark($rawMail, '[SPAM] ', 7.5);
checkTrue('Praefix im Betreff', str_contains($markedMail, "Subject: [SPAM] Hallo Welt\r\n"));
checkTrue('Marker-Header gesetzt', str_contains($markedMail, SubjectMarker::MARKER_HEADER . ':'));
checkTrue('Score-Header gesetzt', str_contains($markedMail, SubjectMarker::SCORE_HEADER . ': 7.5000'));
checkTrue('Header und Body getrennt', str_contains($markedMail, "\r\n\r\nBody text."));
check('markiert erkannt', true, SubjectMarker::isMarked($markedMail));
check('unmarkiert nicht als markiert', false, SubjectMarker::isMarked($rawMail));
check('Round-Trip stellt Original wieder her', $rawMail, SubjectMarker::unmark($markedMail, '[SPAM] '));
check('leerer Praefix aendert nichts', $rawMail, SubjectMarker::mark($rawMail, ''));

echo "\n== IMAP-Ordner: Zuordnung und Pruefung ==\n";
$dotFolders = ['INBOX', 'INBOX.Spam', 'INBOX.Sent', 'INBOX.Trash', 'INBOX.Quarantäne', 'INBOX.Entwürfe'];
$slashFolders = ['INBOX', 'INBOX/Junk', 'INBOX/Sent'];
check('Trennzeichen Punkt erkannt', '.', ImapService::folderDelimiterOf($dotFolders));
check('Trennzeichen Schraegstrich erkannt', '/', ImapService::folderDelimiterOf($slashFolders));
check('ohne Hierarchie bleibt Punkt', '.', ImapService::folderDelimiterOf(['INBOX']));
check('Blattname INBOX.Spam', 'Spam', ImapService::folderLeaf('INBOX.Spam', '.'));
check('Blattname INBOX/Junk', 'Junk', ImapService::folderLeaf('INBOX/Junk', '/'));
check('Blattname ohne Trenner', 'INBOX', ImapService::folderLeaf('INBOX', '.'));
check('Blattname mit mehreren Ebenen', 'Spam', ImapService::folderLeaf('INBOX.Archiv.Spam', '.'));
$dotHints = ImapService::folderHints($dotFolders, '.');
check('Vorschlag Posteingang', 'INBOX', $dotHints['inbox'] ?? null);
check('Vorschlag Spam-Ordner', 'INBOX.Spam', $dotHints['spam'] ?? null);
check('Vorschlag Quarantaene (Umlaut)', 'INBOX.Quarantäne', $dotHints['quarantine'] ?? null);
$slashHints = ImapService::folderHints($slashFolders, '/');
check('Vorschlag Spam-Ordner Junk', 'INBOX/Junk', $slashHints['spam'] ?? null);
check('kein Quarantaene-Vorschlag ohne Ordner', false, isset($slashHints['quarantine']));
$ambiguous = ImapService::folderHints(['INBOX', 'INBOX.Spam', 'INBOX.Junk'], '.');
check('mehrdeutiger Spam-Ordner ergibt keinen Vorschlag', false, isset($ambiguous['spam']));
check('Ordner vorhanden', true, ImapService::folderListed('inbox.spam', $dotFolders));
check('Ordner fehlt', false, ImapService::folderListed('INBOX.Spam2', $dotFolders));
check('leerer Name gilt nicht als vorhanden', false, ImapService::folderListed('', $dotFolders));
check('keine Warnung bei passenden Ordnern', [], ImapService::folderWarnings(['inbox' => 'INBOX', 'spam' => 'INBOX.Spam', 'quarantine' => ''], $dotFolders));
$warn = ImapService::folderWarnings(['inbox' => 'INBOX', 'spam' => 'INBOX.Spam2', 'quarantine' => 'INBOX.Quar'], $dotFolders);
check('Warnung bei unbekanntem Spam-Ordner', 1, count(array_filter($warn, static fn (string $w): bool => str_contains($w, 'Spam-Ordner') && str_contains($w, 'INBOX.Spam2'))));
check('Warnung bei unbekanntem Quarantaene-Ordner', 1, count(array_filter($warn, static fn (string $w): bool => str_contains($w, 'Quarantäne-Ordner'))));
check('keine Warnung ohne Serverliste', [], ImapService::folderWarnings(['inbox' => 'X', 'spam' => 'Y'], []));

echo "\n== Mini-IMAP-Client: LIST-Antworten und UTF-7 ==\n";
check('LIST-Zeile mit Punkt-Trenner', ['.', 'INBOX.Spam'], MiniImapClient::parseListLine('* LIST (\\HasNoChildren) "." "INBOX.Spam"'));
check('LIST-Zeile mit Schraegstrich', ['/', 'INBOX/Junk'], MiniImapClient::parseListLine('* LIST (\\HasNoChildren) "/" INBOX/Junk'));
check('LIST-Zeile mit NIL-Trenner', ['', 'INBOX'], MiniImapClient::parseListLine('* LIST (\\HasNoChildren) NIL INBOX'));
check('LIST-Zeile mit Leerzeichen im Namen', ['.', 'INBOX.Sent Items'], MiniImapClient::parseListLine('* LIST () "." "INBOX.Sent Items"'));
check('LIST-Zeile mit Escapes', ['.', 'INBOX.Say "Hi"'], MiniImapClient::parseListLine('* LIST () "." "INBOX.Say \\"Hi\\""'));
check('LIST-Zeile mit Literal ist ungueltig', null, MiniImapClient::parseListLine('* LIST () "." {12}'));
check('LIST-Antwort OK ist keine Ordnerzeile', null, MiniImapClient::parseListLine('A1 OK LIST completed'));
check('UTF-7: Umlaut dekodiert (RFC-3501-Beispiel)', 'INBOX.Quarantäne', MiniImapClient::decodeMailboxName('INBOX.Quarant&AOQ-ne'));
check('UTF-7: Umlaut kodiert', 'INBOX.Quarant&AOQ-ne', MiniImapClient::encodeMailboxName('INBOX.Quarantäne'));
check('UTF-7: RFC-Beispiel A&AOQ-', 'A&AOQ-', MiniImapClient::encodeMailboxName('Aä'));
check('UTF-7: RFC-Beispiel dekodiert', 'Aä', MiniImapClient::decodeMailboxName('A&AOQ-'));
check('UTF-7: kaufmaennisches Und', 'R&D', MiniImapClient::decodeMailboxName('R&-D'));
check('UTF-7: ASCII bleibt', 'INBOX.Spam', MiniImapClient::decodeMailboxName('INBOX.Spam'));
check('UTF-7: Hin- und Rueckweg mit Umlaut', 'INBOX.Quarantäne', MiniImapClient::decodeMailboxName(MiniImapClient::encodeMailboxName('INBOX.Quarantäne')));
check('UTF-7: Hin- und Rueckweg mit Und', 'A&B', MiniImapClient::decodeMailboxName(MiniImapClient::encodeMailboxName('A&B')));
$emojiFolder = 'INBOX.' . "\u{1F4EC}";
check('UTF-7: Hin- und Rueckweg mit Emoji', $emojiFolder, MiniImapClient::decodeMailboxName(MiniImapClient::encodeMailboxName($emojiFolder)));

echo "\n== Nativer Treiber: Ordnernamen (UTF-7) ==\n";
check('NativeDriver: UTF-7-Name wird dekodiert', 'INBOX.Quarantäne', NativeDriver::decodeFolderName('INBOX.Quarant&AOQ-ne'));
check('NativeDriver: reiner ASCII-Name bleibt', 'INBOX.Spam', NativeDriver::decodeFolderName('INBOX.Spam'));
check('NativeDriver: Und-Zeichen dekodiert', 'R&D', NativeDriver::decodeFolderName('R&-D'));
check('NativeDriver: Kodierung Umlaut', 'INBOX.Quarant&AOQ-ne', NativeDriver::encodeFolderName('INBOX.Quarantäne'));
check('NativeDriver: Kodierung ASCII unveraendert', 'INBOX.Spam', NativeDriver::encodeFolderName('INBOX.Spam'));
check('NativeDriver: Rundlauf Umlaut', 'INBOX.Entwürfe', NativeDriver::decodeFolderName(NativeDriver::encodeFolderName('INBOX.Entwürfe')));
check('NativeDriver: encode erwartet genau ein Argument', 1, (new \ReflectionMethod(NativeDriver::class, 'encodeFolderName'))->getNumberOfParameters());

// Regression: imap_uid_search() does not exist in PHP (ext-imap only knows
// imap_search with the flag SE_UID). The call must not appear again.
$nativeSource = (string) file_get_contents(__DIR__ . '/../src/Imap/NativeDriver.php');
check('NativeDriver: kein Aufruf von imap_uid_search()', false, str_contains($nativeSource, 'imap_uid_search('));
check('NativeDriver: UID-Suche nutzt imap_search mit SE_UID', true, str_contains($nativeSource, 'imap_search($this->stream, $criteria, SE_UID)'));
check('NativeDriver: isAvailable() prueft aufrufbare Funktionen', true, NativeDriver::isAvailable() === (extension_loaded('imap') && function_exists('imap_open') && function_exists('imap_search') && function_exists('imap_fetchheader') && function_exists('imap_fetchbody')));
check('NativeDriver: isAvailable() ist boolesch', 'boolean', gettype(NativeDriver::isAvailable()));

// Regression: every imap_* function the native driver calls has to exist in PHP
// (otherwise "Call to undefined function App\Imap\imap_…").
preg_match_all('/\bimap_[a-z_]+\s*\(/', $nativeSource, $imapCalls);
$imapFunctions = [];
foreach ($imapCalls[0] as $call) {
    $imapFunctions[] = rtrim(trim($call), '(');
}
$imapFunctions = array_values(array_unique($imapFunctions));
// Known functions of ext-imap; anything else would be a typo or an invention.
$knownImapFunctions = [
    'imap_open', 'imap_close', 'imap_reopen', 'imap_list', 'imap_getmailboxes', 'imap_createmailbox',
    'imap_search', 'imap_fetchheader', 'imap_fetchstructure', 'imap_fetchbody', 'imap_fetch_overview',
    'imap_mail_move', 'imap_delete', 'imap_expunge', 'imap_append', 'imap_fetchflags',
    'imap_clearflag_full', 'imap_setflag_full', 'imap_num_msg', 'imap_get_quota', 'imap_last_error',
    'imap_errors', 'imap_status',
];
$unknownImap = array_values(array_diff($imapFunctions, $knownImapFunctions));
check('NativeDriver: alle aufgerufenen imap_*-Funktionen sind bekannte ext-imap-Funktionen', [], $unknownImap);
check('NativeDriver: imap_search ist dabei', true, in_array('imap_search', $imapFunctions, true));

// Regression: driver selection and platform detection have to reach the same
// assessment at run time; without ext-imap the pure PHP driver is chosen and the
// native driver reports itself as not available.
$capsImap = \App\Config\Platform::detect();
check('Platform: imap_driver ist native oder pure', true, in_array($capsImap['imap_driver'], ['native', 'pure'], true));
check('Platform: native Treiber nur bei aufrufbaren Funktionen', true, ($capsImap['imap_driver'] === 'native') === NativeDriver::isAvailable());
check('Platform: imap_native passt zu isAvailable()', NativeDriver::isAvailable(), (bool) ($capsImap['imap_native'] ?? false));
// Without a database the default value (empty) is assumed for the driver selection.
$settingsProp = new \ReflectionProperty(\App\Config\Settings::class, 'cache');
$settingsProp->setAccessible(true);
$previousSettingsCache = $settingsProp->getValue();
$settingsProp->setValue(null, []);
try {
    $selectedDriver = ImapService::defaultDriver();
} finally {
    $settingsProp->setValue(null, $previousSettingsCache);
}
check('ImapService: Treiber passt zur Plattform', true, NativeDriver::isAvailable() ? $selectedDriver instanceof NativeDriver : $selectedDriver instanceof \App\Imap\PureDriver);
if (!NativeDriver::isAvailable()) {
    $threw = false;
    try {
        (new NativeDriver())->connect(new \App\Imap\ImapConfig('example.invalid', 993, 'u', 'p', 'ssl', true));
    } catch (\RuntimeException $e) {
        $threw = str_contains($e->getMessage(), 'ext-imap');
    }
    check('NativeDriver: connect() meldet fehlendes ext-imap statt Funktionfehler', true, $threw);
}

echo "\n== Aufraeum-Checkliste ==\n";
$cleanupPaths = array_column(CleanupChecklist::items(), 'path');
check('Checkliste enthaelt Installer', true, in_array('public/install.php', $cleanupPaths, true));
check('Checkliste enthaelt Installer-Token', true, in_array('config/.install.token', $cleanupPaths, true));
check('Checkliste laesst das Schema fuer Updates liegen', false, in_array('database/schema.sql', $cleanupPaths, true));
check('Checkliste enthaelt tools/', true, in_array('tools/', $cleanupPaths, true));
check('Checkliste enthaelt keine Pflichtdateien (config/local.php)', false, in_array('config/local.php', $cleanupPaths, true));
check('Checkliste enthaelt keine Pflichtdateien (.htaccess)', false, in_array('.htaccess', $cleanupPaths, true));
$fakeRoot = sys_get_temp_dir() . '/sf-cleanup-test-' . getmypid();
@mkdir($fakeRoot . '/public', 0777, true);
@mkdir($fakeRoot . '/tools', 0777, true);
@mkdir($fakeRoot . '/config', 0777, true);
file_put_contents($fakeRoot . '/public/install.php', '<?php');
file_put_contents($fakeRoot . '/README.md', 'x');
file_put_contents($fakeRoot . '/config/local.php', '<?php');
$checked = CleanupChecklist::check($fakeRoot);
$byPath = [];
foreach ($checked as $row) {
    $byPath[$row['path']] = $row;
}
check('check(): vorhandener Installer erkannt', true, $byPath['public/install.php']['exists'] ?? null);
check('check(): vorhandener tools-Ordner erkannt', true, $byPath['tools/']['exists'] ?? null);
check('check(): Schema wird nicht bewertet', false, isset($byPath['database/schema.sql']));
check('check(): Pflichtdatei config/local.php wird nicht bewertet', false, isset($byPath['config/local.php']));
check('remainingRequired(): nur Pflicht-Dateien melden', ['public/install.php', 'tools/'], CleanupChecklist::remainingRequired($checked));
@unlink($fakeRoot . '/public/install.php');
@unlink($fakeRoot . '/README.md');
@unlink($fakeRoot . '/config/local.php');
@rmdir($fakeRoot . '/public');
@rmdir($fakeRoot . '/tools');
@rmdir($fakeRoot . '/config');
@rmdir($fakeRoot);

echo "\n== Aufraeum-Checkliste: Loeschen ueber die Oberflaeche ==\n";
$delRoot = sys_get_temp_dir() . '/sf-cleanup-del-' . getmypid();
@mkdir($delRoot . '/public', 0777, true);
@mkdir($delRoot . '/tools/sub', 0777, true);
@mkdir($delRoot . '/config', 0777, true);
@mkdir($delRoot . '/database', 0777, true);
file_put_contents($delRoot . '/public/install.php', '<?php');
file_put_contents($delRoot . '/public/index.php', '<?php // muss bleiben');
file_put_contents($delRoot . '/tools/a.php', 'x');
file_put_contents($delRoot . '/tools/sub/b.php', 'x');
file_put_contents($delRoot . '/README.md', 'x');
file_put_contents($delRoot . '/config/local.php', '<?php // muss bleiben');
file_put_contents($delRoot . '/config/.install.token', 'tok');
$items = CleanupChecklist::items();
$r1 = CleanupChecklist::delete($delRoot, $items, 'public/install.php');
check('delete(): Installer-Datei geloescht', [true, false], [$r1['ok'], file_exists($delRoot . '/public/install.php')]);
check('delete(): Pflichtdatei im selben Ordner bleibt', true, is_file($delRoot . '/public/index.php'));
$r2 = CleanupChecklist::delete($delRoot, $items, 'tools/');
check('delete(): Ordner tools/ rekursiv geloescht', [true, false, false], [$r2['ok'], is_dir($delRoot . '/tools'), file_exists($delRoot . '/tools/sub/b.php')]);
$r3 = CleanupChecklist::delete($delRoot, $items, 'config/.install.token');
check('delete(): Token geloescht', [true, false], [$r3['ok'], file_exists($delRoot . '/config/.install.token')]);
check('delete(): config/local.php bleibt', true, is_file($delRoot . '/config/local.php'));
$r4 = CleanupChecklist::delete($delRoot, $items, 'config/local.php');
check('delete(): Pflichtdatei nicht loeschbar', false, $r4['ok']);
check('delete(): Pflichtdatei bleibt nach Versuch', true, is_file($delRoot . '/config/local.php'));
$r5 = CleanupChecklist::delete($delRoot, $items, '../x');
check('delete(): Pfad ausserhalb der Liste abgelehnt', false, $r5['ok']);
$r6 = CleanupChecklist::delete($delRoot, $items, 'public/index.php');
check('delete(): Nicht-Listeneintrag abgelehnt', false, $r6['ok']);
$r7 = CleanupChecklist::delete($delRoot, $items, 'database/schema.sql');
check('delete(): nicht vorhandene Datei meldet Fehler', false, $r7['ok']);
$r8 = CleanupChecklist::delete($delRoot, $items, 'README.md');
check('delete(): optionale Doku-Datei loeschbar', [true, false], [$r8['ok'], file_exists($delRoot . '/README.md')]);
check('find(): exakter Eintrag', 'tools/', CleanupChecklist::find($items, 'tools/')['path'] ?? null);
check('find(): kein Treffer fuer Teilpfad', null, CleanupChecklist::find($items, 'public'));
@unlink($delRoot . '/public/index.php');
@unlink($delRoot . '/config/local.php');
@rmdir($delRoot . '/public');
@rmdir($delRoot . '/config');
@rmdir($delRoot . '/database');
@rmdir($delRoot);

echo "\n== Cronjobs ueber HTTP: Schluessel und Adressen ==\n";
$cronToken = WebCron::generate();
check('generate(): 64 Hex-Zeichen (32 Byte)', [64, true], [strlen($cronToken), ctype_xdigit($cronToken)]);
check('generate(): zwei Schluessel verschieden', true, $cronToken !== WebCron::generate());
$cronValid = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
check('verify(): richtiger Schluessel akzeptiert', true, WebCron::verify($cronValid, $cronValid));
check('verify(): falscher Schluessel abgelehnt', false, WebCron::verify(str_repeat('0', 64), $cronValid));
check('verify(): leerer Schluessel abgelehnt', false, WebCron::verify('', $cronValid));
check('verify(): null abgelehnt', false, WebCron::verify(null, $cronValid));
check('verify(): zu kurzer Schluessel abgelehnt', false, WebCron::verify('kurz', 'kurz'));
check('verify(): Schluessel mit Leerraum wird getrimmt', true, WebCron::verify('  ' . $cronValid . "\n", $cronValid));
check('verify(): ohne gespeicherten Schluessel abgelehnt', false, WebCron::verify($cronValid, ''));
check('verify(): Schluessel unterschiedlicher Laenge abgelehnt', false, WebCron::verify(str_repeat('a', 32), str_repeat('a', 64)));
check('keyFromRequest(): Header X-Cron-Key', 'abc', WebCron::keyFromRequest(['HTTP_X_CRON_KEY' => 'abc'], ['key' => 'post'], ['token' => 'get']));
check('keyFromRequest(): Authorization Bearer', 'bear', WebCron::keyFromRequest(['HTTP_AUTHORIZATION' => 'Bearer bear'], [], []));
check('keyFromRequest(): Header schlaegt POST und GET', 'h', WebCron::keyFromRequest(['HTTP_X_CRON_KEY' => 'h'], ['key' => 'p'], ['token' => 'g']));
check('keyFromRequest(): POST-Feld key', 'postkey', WebCron::keyFromRequest([], ['key' => ' postkey '], ['token' => 'get']));
check('keyFromRequest(): POST schlaegt GET', 'postkey', WebCron::keyFromRequest([], ['key' => 'postkey'], ['token' => 'get']));
check('keyFromRequest(): Rueckfall GET token', 'getkey', WebCron::keyFromRequest([], [], ['token' => 'getkey']));
check('keyFromRequest(): nichts vorhanden', '', WebCron::keyFromRequest([], [], []));
check('keyFromRequest(): leeres POST-Feld faellt auf GET zurueck', 'getkey', WebCron::keyFromRequest([], ['key' => '  '], ['token' => 'getkey']));
check('keyFromRequest(): Authorization ohne Bearer ignoriert', '', WebCron::keyFromRequest(['HTTP_AUTHORIZATION' => 'Basic xyz'], [], []));
check('isValidJob(): alle fuenf Jobs gueltig', true, WebCron::isValidJob('cron') && WebCron::isValidJob('update-rules') && WebCron::isValidJob('update-lists') && WebCron::isValidJob('daily-report') && WebCron::isValidJob('maintenance'));
check('isValidJob(): unbekannter Job abgelehnt', false, WebCron::isValidJob('shell') || WebCron::isValidJob('../cron') || WebCron::isValidJob(''));
check('JOBS: genau fuenf Jobs', 5, count(WebCron::JOBS));
check('jobUrl(): Hauptlauf', 'https://example.org/spamfilter/public/cron.php?job=cron', WebCron::jobUrl('https://example.org/spamfilter/public/', 'cron'));
check('jobUrl(): Update-Listen', 'https://example.org/spamfilter/public/cron.php?job=update-lists', WebCron::jobUrl('https://example.org/spamfilter/public', 'update-lists'));
check('jobUrls(): liefert je Job eine Adresse', 5, count(WebCron::jobUrls('https://example.org/spamfilter/public')));
check('cronLine(): POST mit Header X-Cron-Key', 'curl -sS -X POST -H "X-Cron-Key: TOKEN" "https://example.org/cron.php?job=cron"', WebCron::cronLine('https://example.org/cron.php?job=cron', 'TOKEN'));
check('cronLinePost(): POST-Feld key', 'curl -sS -X POST --data-urlencode "key=TOKEN" "https://example.org/cron.php?job=cron"', WebCron::cronLinePost('https://example.org/cron.php?job=cron', 'TOKEN'));
check('schedule(): fuer jeden Job ein Zeitplan', [true, true, true, true, true], [
    WebCron::schedule('update-rules') !== '',
    WebCron::schedule('cron') !== '',
    WebCron::schedule('update-lists') !== '',
    WebCron::schedule('daily-report') !== '',
    WebCron::schedule('maintenance') !== '',
]);
check('heartbeatFile(): je Job eine eigene Datei', [true, true], [
    str_ends_with(WebCron::heartbeatFile('cron'), 'heartbeat-cron.json'),
    WebCron::heartbeatFile('cron') !== WebCron::heartbeatFile('maintenance'),
]);
check('Page::jobState(): nie gelaufen = muted', 'muted', Page::jobState('cron', null));
check('Page::jobState(): Hauptlauf vor 10 Min. = ok', 'ok', Page::jobState('cron', 600));
check('Page::jobState(): Hauptlauf vor 40 Min. = warn', 'warn', Page::jobState('cron', 2400));
check('Page::jobState(): Wartung vor 2 Tagen = ok', 'ok', Page::jobState('maintenance', 2 * 86400));
check('Page::jobState(): Wartung vor 10 Tagen = warn', 'warn', Page::jobState('maintenance', 10 * 86400));
check('Page::expectedInterval(): Hauptlauf 30 Min.', 1800, Page::expectedInterval('cron'));

echo "\n== Lernmodus: Nachricht im Ordner umbenennen ==\n";
$fake = new FakeImapDriver();
$service = new ImapService($fake);
$marked = InPlaceMarker::mark($service, 'INBOX', 7, '[SPAM] ');
check('InPlaceMarker: Markieren erfolgreich', true, $marked['ok']);
check('InPlaceMarker: Betreff traegt den Praefix', true, str_contains($fake->lastAppend, 'Subject: [SPAM] Hallo'));
check('InPlaceMarker: Marker-Header gesetzt', true, str_contains($fake->lastAppend, 'X-Spamfilter-Marked'));
check('InPlaceMarker: Original entfernt', false, isset($fake->folders['INBOX'][7]));
check('InPlaceMarker: neue Nachricht angehaengt', true, count($fake->folders['INBOX']) === 1);

$fake2 = new FakeImapDriver('[SPAM] Hallo');
$service2 = new ImapService($fake2);
$unmarked = InPlaceMarker::unmark($service2, 'INBOX', 7, '[SPAM] ');
check('InPlaceMarker: Entmarkieren erfolgreich', true, $unmarked['ok']);
check('InPlaceMarker: Praefix wieder entfernt', true, str_contains($fake2->lastAppend, 'Subject: Hallo')
    && !str_contains($fake2->lastAppend, 'Subject: [SPAM]'));
check('InPlaceMarker: Marker-Header wieder entfernt', false, str_contains($fake2->lastAppend, 'X-Spamfilter-Marked'));

$fake3 = new FakeImapDriver();
$service3 = new ImapService($fake3);
$noPrefix = InPlaceMarker::mark($service3, 'INBOX', 7, '');
check('InPlaceMarker: ohne Praefix kein Rewrite', false, $noPrefix['ok']);
check('InPlaceMarker: Original unveraendert', true, isset($fake3->folders['INBOX'][7]));

echo "\n== Lernmodus: Entscheidung nach Postfach-Einstellung ==\n";
check('plan(): Spam-Modus verschiebt in den Spam-Ordner', ['move', 'INBOX.Spam'],
    array_values(MessageActions::plan('spam', 'INBOX.Spam', 'INBOX.Q')));
check('plan(): Quarantäne-Modus nutzt den Quarantäne-Ordner', ['move', 'INBOX.Q'],
    array_values(MessageActions::plan('quarantine', 'INBOX.Spam', 'INBOX.Q')));
check('plan(): Quarantäne ohne Ordner faellt auf Spam zurueck', ['move', 'INBOX.Spam'],
    array_values(MessageActions::plan('quarantine', 'INBOX.Spam', '')));
check('plan(): Lernmodus markiert nur, kein Ordner', ['mark', ''],
    array_values(MessageActions::plan('mark', 'INBOX.Spam', 'INBOX.Q')));

echo "\n== Oberflaeche: Content-Security-Policy (kein Inline-JavaScript) ==\n";
$publicDir = Config::appPath() . '/public';
$inlineFiles = [];
$scriptFiles = [];
foreach ((array) glob($publicDir . '/*.php') as $file) {
    $content = (string) file_get_contents($file);
    if (preg_match('/<[^>]*\son[a-z]+\s*=/i', $content) === 1) {
        $inlineFiles[] = basename($file);
    }
    if (preg_match('/<script\b/i', $content) === 1) {
        $scriptFiles[] = basename($file);
    }
}
check('Keine Inline-Event-Handler in den Seiten', [], $inlineFiles);
check('Keine Inline-Skripte in den Seiten', [], $scriptFiles);
check('app.js wird ausgeliefert', true, is_file($publicDir . '/assets/app.js'));
check('Layout bindet app.js ein', true, str_contains(
    (string) file_get_contents(Config::appPath() . '/src/View/layout.php'),
    'assets/app.js'
));
check('CSP erlaubt nur eigene Skripte', true, str_contains(
    (string) file_get_contents($publicDir . '/.htaccess'),
    "script-src 'self'"
));
check('Postfach-Auswahl sendet das Formular ab', true, str_contains(
    (string) file_get_contents(Config::appPath() . '/src/View/messages.php'),
    'data-autosubmit'
));

echo "\n== ext-imap: nur vorhandene Funktionen verwenden ==\n";
// The list of real ext-imap functions (PHP 8.x). Without the loaded extension
// the check is made against this reference.
$knownImapFunctions = [
    'imap_8bit', 'imap_alerts', 'imap_append', 'imap_base64', 'imap_binary', 'imap_body',
    'imap_bodystruct', 'imap_check', 'imap_clearflag_full', 'imap_close', 'imap_create',
    'imap_createmailbox', 'imap_delete', 'imap_deletemailbox', 'imap_errors', 'imap_expunge',
    'imap_fetch_overview', 'imap_fetchbody', 'imap_fetchheader', 'imap_fetchmime',
    'imap_fetchstructure', 'imap_fetchtext', 'imap_gc', 'imap_get_quota', 'imap_get_quotaroot',
    'imap_getacl', 'imap_getmailboxes', 'imap_getsubscribed', 'imap_headerinfo', 'imap_headers',
    'imap_is_open', 'imap_last_error', 'imap_list', 'imap_listmailbox', 'imap_listscan',
    'imap_listsubscribed', 'imap_lsub', 'imap_mail', 'imap_mail_compose', 'imap_mail_copy',
    'imap_mail_move', 'imap_mailboxmsginfo', 'imap_mime_header_decode', 'imap_msgno',
    'imap_mutf7_to_utf8', 'imap_num_msg', 'imap_num_recent', 'imap_open', 'imap_ping',
    'imap_qprint', 'imap_rename', 'imap_renamemailbox', 'imap_reopen', 'imap_rfc822_parse_adrlist',
    'imap_rfc822_parse_headers', 'imap_rfc822_write_address', 'imap_savebody', 'imap_scan',
    'imap_scanmailbox', 'imap_search', 'imap_set_quota', 'imap_setacl', 'imap_setflag_full',
    'imap_sort', 'imap_status', 'imap_subscribe', 'imap_thread', 'imap_timeout', 'imap_uid',
    'imap_undelete', 'imap_unsubscribe', 'imap_utf7_decode', 'imap_utf7_encode', 'imap_utf8',
    'imap_utf8_to_mutf7',
];
if (extension_loaded('imap')) {
    $knownImapFunctions = get_extension_funcs('imap');
}
$usedImapFunctions = [];
foreach ((array) glob(Config::appPath() . '/src/Imap/*.php') as $file) {
    $content = (string) file_get_contents($file);
    if (preg_match_all('/\b(imap_[a-z0-9_]+)\s*\(/', $content, $matches) > 0) {
        foreach ($matches[1] as $function) {
            $usedImapFunctions[$function] = basename($file);
        }
    }
}
$unknownImapFunctions = [];
foreach ($usedImapFunctions as $function => $file) {
    if (!in_array($function, $knownImapFunctions, true)) {
        $unknownImapFunctions[$function] = $file;
    }
}
check('Alle ext-imap-Aufrufe existieren', [], $unknownImapFunctions);
check('NativeDriver nutzt imap_fetch_overview statt imap_fetchflags', true,
    str_contains((string) file_get_contents(Config::appPath() . '/src/Imap/NativeDriver.php'), 'imap_fetch_overview')
    && !str_contains((string) file_get_contents(Config::appPath() . '/src/Imap/NativeDriver.php'), 'imap_fetchflags('));
check('Konstanten der UID-Suche vorhanden', true,
    !extension_loaded('imap') || (defined('SE_UID') && defined('FT_UID') && defined('CP_UID') && defined('ST_UID')));

echo "\n== Mail-Schluessel: ordnerunabhaengig ==\n";
$keyMail = static fn (string $subject, string $id, string $from = 'a@example.org') => \App\Spam\MailKey::of(
    MessageNormalizer::normalize(['subject' => $subject, 'from_addr' => $from, 'date' => 'x', 'headers' => $id === '' ? [] : ['message-id' => $id]], [])
);
check('Praefix aendert den Schluessel nicht (mit Message-ID)', $keyMail('Hallo', '<1@x>'), $keyMail('[SPAM] Hallo', '<1@x>'));
check('Praefix aendert den Schluessel nicht (ohne Message-ID)', $keyMail('Hallo', ''), $keyMail('[SPAM] Hallo', ''));
check('Andere Message-ID, anderer Schluessel', false, $keyMail('Hallo', '<1@x>') === $keyMail('Hallo', '<2@x>'));
check('Gleiche Message-ID, fremder Absender, anderer Schluessel', false, $keyMail('Hallo', '<1@x>') === $keyMail('Hallo', '<1@x>', 'b@example.org'));

echo "\n== Wartung: Empfangsdatum und Quarantaene ==\n";
$fakeAge = new FakeImapDriver();
$fakeAge->folders['Q'] = [1 => ['raw' => 'alt', 'flags' => []], 2 => ['raw' => 'neu', 'flags' => []], 3 => ['raw' => 'ohne Datum', 'flags' => []]];
$fakeAge->folders['S'] = [];
$fakeAge->internalDates = [1 => time() - 10 * 86400, 2 => time() - 3600];
$ageService = new ImapService($fakeAge);
check('Quarantaene: nur die abgelaufene Mail wird verschoben', 1, \App\Cron\JobRunner::releaseQuarantine($ageService, 'Q', 'S', 7));
check('Quarantaene: verschoben statt geloescht', 1, count($fakeAge->folders['S']));
check('Ohne Empfangsdatum bleibt die Mail liegen', [2, 3], array_keys($fakeAge->folders['Q']));

echo "\n== Regeldateien: Vergleiche ohne eval ==\n";
$compare = new \ReflectionMethod(\App\Spam\SA\EvalRegistry::class, 'compare');
check('Vergleich > 5', true, $compare->invoke(null, 6.0, '> 5'));
check('Vergleich <= 0.5', false, $compare->invoke(null, 1.0, '<= 0.5'));
check('Vergleich == 0', true, $compare->invoke(null, 0.0, '== 0'));
check('Code wird nicht ausgefuehrt', false, $compare->invoke(null, 1.0, '> 0 || print("x")'));
check('EvalRegistry enthaelt kein eval()', 0, preg_match('/\beval\s*\(/', (string) file_get_contents(__DIR__ . '/../src/Spam/SA/EvalRegistry.php')));

echo "\n== Regel-Update: Adressen und Pruefsumme ==\n";
check('Version 4.0 wird zu 0.0.4', '0.0.4.updates.spamassassin.org', \App\Cron\JobRunner::versionHost('updates.spamassassin.org', '4.0'));
$mirrors = \App\Cron\JobRunner::parseMirrors("# c\nhttp://unsicher.example/ weight=9\nhttps://sicher.example/ weight=2\n#https://aus.example/\n");
sort($mirrors);
check('Mirrors nur per HTTPS, http wird umgestellt', ['https://sicher.example', 'https://unsicher.example'], $mirrors);
check('SHA-256 passt', true, \App\Spam\SA\ArchiveVerifier::checksumMatches('abc', hash('sha256', 'abc') . "  a.tar.gz\n"));
check('SHA-512 passt', true, \App\Spam\SA\ArchiveVerifier::checksumMatches('abc', hash('sha512', 'abc') . "  a.tar.gz\n"));
check('SHA-512 passt nicht', false, \App\Spam\SA\ArchiveVerifier::checksumMatches('abd', hash('sha512', 'abc') . "  a.tar.gz\n"));

echo "\n== DNSBL: Antwortcodes ==\n";
$dnsbl = static fn (string $ip) => (new \App\Spam\DnsblChecker(static fn (string $h): array => [['ip' => $ip]]))->checkIp('192.0.2.1');
check('127.0.0.2 ist ein Treffer', true, $dnsbl('127.0.0.2')['listed']);
check('127.255.255.254 ist kein Treffer', false, $dnsbl('127.255.255.254')['listed']);
$limited = new \App\Spam\DnsblChecker(static fn (string $h): array => []);
$limited->checkIp('192.0.2.1');
$limited->checkIp('192.0.2.2');
check('Limit je Nachricht greift', true, $limited->checkIp('192.0.2.3')['error']);
$limited->reset();
check('Nach reset() wird wieder abgefragt', false, $limited->checkIp('192.0.2.3')['error']);

echo "\n== SpamAssassin: Regeln lesen ==\n";
$saParser = new \App\Spam\SA\ConfigParser(['Mail::SpamAssassin::Plugin::MIMEEval']);
$saParser->parseString(<<<'CF'
ifplugin Mail::SpamAssassin::Plugin::MIMEEval
  body __WORT /gewinn/i
endif
if !plugin(Mail::SpamAssassin::Plugin::MIMEEval)
  body OHNE_PLUGIN /./
endif
if can(Mail::SpamAssassin::Conf::feature_bug6558_free) && (version >= 3.004000)
  meta NEUE_SYNTAX __WORT && !__GIBT_ES_NICHT   # Kommentar
endif
body __MEHRFACH /ja/
tflags __MEHRFACH multiple maxhits=5
meta DREIMAL __MEHRFACH >= 3
header BETREFF Subject =~ /Angebot/
score BETREFF 2.5
header ABSENDER From:addr =~ /@boese\.example$/
body NUR_BETREFF /Sonderangebot/
uri LINK /^https?:\/\/www\.ziel\.example\/a\?utm_source=x/
mimeheader ANHANG Content-Type =~ /application\/zip/
header ENTLASTUNG Subject =~ /Angebot/
tflags ENTLASTUNG nice
CF);
$saRules = $saParser->getRules();
check('if !plugin() wird beachtet', false, isset($saRules['OHNE_PLUGIN']));
check('if can() && version wird beachtet', true, isset($saRules['NEUE_SYNTAX']));
check('nice-Regel ohne Score zaehlt negativ', -1.0, $saRules['ENTLASTUNG']->getScore());

$saRaw = "From: Test <a@boese.example>\nTo: b@example.org\nSubject: =?UTF-8?Q?Sonderangebot_f=C3=BCr_Sie_Angebot?=\n"
    . "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"x\"\n\n--x\nContent-Type: text/html; charset=UTF-8\nContent-Transfer-Encoding: quoted-printable\n\n"
    . "<p>Ihr Ge=\nwinn: ja ja ja</p><a href=3D\"http://www.ziel.example/a?utm_source=3Dx\">hier</a>\n"
    . "--x\nContent-Type: application/zip; name=\"a.zip\"\nContent-Transfer-Encoding: base64\n\nUEs=\n--x--\n";
$saMessage = MessageNormalizer::normalize([], ['raw' => $saRaw]);
$saResult = (new \App\Spam\SA\Engine($saParser))->check($saMessage);
foreach (['NEUE_SYNTAX' => 'Unbekannte Regel in meta zaehlt als 0', 'DREIMAL' => 'tflags multiple zaehlt Treffer',
    'BETREFF' => 'Betreff wird dekodiert', 'ABSENDER' => 'From:addr', 'NUR_BETREFF' => 'body enthaelt den Betreff',
    'LINK' => 'uri bleibt unveraendert', 'ANHANG' => 'mimeheader prueft MIME-Teile'] as $rule => $label) {
    checkTrue($label, isset($saResult['hits'][$rule]));
}

$saBig = new \App\Spam\SA\ConfigParser(['Mail::SpamAssassin::Plugin::ReplaceTags']);
$saBig->parseString("replace_start <\nreplace_end >\nreplace_tag BIG (?:" . implode('|', array_map(static fn (int $i): string => 'wort' . $i, range(1, 3000)))
    . ")\nbody GROSS /<BIG> <BIG> <BIG> <BIG> <BIG>/\nreplace_rules GROSS\n");
checkTrue('Zu grosse Muster werden als Unterroutine uebersetzt', isset((new \App\Spam\SA\Engine($saBig))->check(
    MessageNormalizer::normalize([], ['raw' => "Subject: x\n\nwort1 wort2 wort3 wort4 wort3000\n"])
)['hits']['GROSS']));

echo "\n== Fusion: Bayes und SpamAssassin ==\n";
check('Unentschiedener Bayes zaehlt nicht', 0.0, SpamDecision::bayesEvidence(0.5));
check('SA-Grenzwert ergibt den Schwellwert', 0.8, round(SpamDecision::saEvidence(5.0), 3));
check('Negativer SA-Score zaehlt nicht', 0.0, SpamDecision::saEvidence(-2.0));

echo "\n== SpamAssassin: DNS-Blocklisten ==\n";
$netParser = new \App\Spam\SA\ConfigParser(['Mail::SpamAssassin::Plugin::DNSEval']);
$netParser->parseString(<<<'CF'
header __ZEN eval:check_rbl('zen', 'zen.example.')
header ZEN_SBL eval:check_rbl_sub('zen', '127.0.0.2')
header ZEN_PBL eval:check_rbl('zen-lastexternal', 'zen.example.', '^127\.0\.0\.1[01]$')
urirhssub DBL_SPAM dbl.example. A 127.0.1.2
body DBL_SPAM eval:check_uridnsbl('DBL_SPAM')
urirhssub SURBL_PH multi.example. A 8
body SURBL_PH eval:check_uridnsbl('SURBL_PH')
uridnsbl_skip_domain harmlos.example
score ZEN_SBL 0 3.5 0 3.5
CF);
$asked = [];
$zoneData = ['34.216.184.93.zen.example' => ['127.0.0.2'], 'boese-seite.example.dbl.example' => ['127.0.1.2'],
    'boese-seite.example.multi.example' => ['127.0.0.24']];
$netEngine = new \App\Spam\SA\Engine($netParser);
$netEngine->evals()->enableDns(new \App\Spam\SA\DnsLists(static function (string $n, string $t) use (&$asked, $zoneData): array {
    $asked[] = $n;
    return $zoneData[$n] ?? [];
}), $netParser);
$netMail = MessageNormalizer::normalize([], ['raw' => "Received: from a.example (a.example [93.184.216.34]) by mx.example.org; Mon, 5 Jan 2026 10:00:00 +0000\n"
    . "Subject: x\n\nhttp://www.boese-seite.example/a http://harmlos.example/\n"]);
$netHits = $netEngine->check($netMail)['hits'];
check('IP- und URI-Listen treffen', ['ZEN_SBL', 'DBL_SPAM', 'SURBL_PH'], array_keys($netHits));
check('Mit Netz gilt Scoreset 1', 3.5, $netHits['ZEN_SBL'] ?? 0.0);
check('Ausgenommene Domain wird nicht abgefragt', [], array_values(preg_grep('/harmlos/', $asked)));
checkTrue('Abgelehnte Abfrage ist kein Treffer', !\App\Spam\SA\DnsLists::matches('127.255.255.254', ''));
$capped = new \App\Spam\SA\DnsLists(static fn (string $n, string $t): array => ['127.0.0.2'], maxQueries: 1);
$capped->query('a.example');
check('Abfrage-Limit je Nachricht', [], $capped->query('b.example'));

echo "\n== SpamAssassin: Welcome-Listen ==\n";
$wlParser = new \App\Spam\SA\ConfigParser(['Mail::SpamAssassin::Plugin::DKIM']);
$wlParser->parseString("def_welcomelist_auth *@*.bank.example\ndef_welcomelist_from_dkim *@shop.example versand.example\n"
    . "header WL_DKIM eval:check_for_def_dkim_welcomelist_from()\ntflags WL_DKIM nice\n");
$wlHits = static function (string $head, string $servId = '') use ($wlParser): bool {
    $engine = new \App\Spam\SA\Engine($wlParser);
    $engine->evals()->setAuthServId($servId);

    return isset($engine->check(MessageNormalizer::normalize([], ['raw' => $head . "Subject: x\n\nText\n"]))['hits']['WL_DKIM']);
};
$hop = "Received: from out.fremd.example (out.fremd.example [93.184.216.34]) by mx.anbieter.example; Mon, 5 Jan 2026 10:00:00 +0000\n";
$auth = "Authentication-Results: mx.anbieter.example; dkim=pass header.d=info.bank.example\n";
$from = "From: <a@info.bank.example>\n";
checkTrue('Signierter Absender der Welcome-Liste trifft', $wlHits($auth . $hop . $from));
checkTrue('Vom Absender mitgeschickter Header zaehlt nicht', !$wlHits($hop . $auth . $from));
checkTrue('Mit Kennung zaehlt er an jeder Stelle', $wlHits($hop . $auth . $from, 'mx.anbieter.example'));
checkTrue('Falsche Kennung zaehlt nicht', !$wlHits($auth . $hop . $from, 'mx.andere.example'));
checkTrue('Signatur einer fremden Domain reicht nicht', !$wlHits("Authentication-Results: mx.anbieter.example; dkim=pass header.d=boese.example\n" . $hop . $from));
checkTrue('Vorgegebene Signaturdomain wird geprueft', $wlHits("Authentication-Results: mx.anbieter.example; dkim=pass header.d=versand.example\n" . $hop . "From: <b@shop.example>\n"));

echo "\n== SpamAssassin: Zustellweg- und Aufbauprüfungen ==\n";
$ctx = static fn (string $raw) => new \App\Spam\SA\MessageContext($raw);
$rcv = static fn (string $helo, string $ip, string $rdns, string $by) => "Received: from $helo ($rdns [$ip]) by $by with ESMTP id X1; Mon, 5 Jan 2026 10:00:00 +0000\n";
$hc = \App\Spam\SA\HeaderChecks::class;
$gm = "From: a@gmail.com\n" . $rcv('pc.example', '93.184.216.34', 'pc.example', 'mx.anbieter.example');
checkTrue('Gmail-Absender ohne Google-Weg ist gefälscht', $hc::forgedGmail($ctx($gm . "\nx\n")));
checkTrue('Gmail mit Google-Kennzeichen ist echt', !$hc::forgedGmail($ctx($gm . 'X-Gm-Message-State: ' . str_repeat('a', 70) . "\nX-Google-Smtp-Source: " . str_repeat('b', 70) . "\n\nx\n")));
checkTrue('IP als HELO', $hc::numericHelo($ctx($rcv('93.184.216.99', '198.51.101.7', 'h.example', 'mx.anbieter.example') . "\nx\n")));
checkTrue('HELO-IP aus fremdem Netz', $hc::heloIpMismatch($ctx($rcv('93.184.216.99', '8.8.4.4', 'h.example', 'mx.anbieter.example') . "\nx\n")));
checkTrue('Zeichensalat im Betreff', $hc::illegalChars($ctx("Subject: \xc0\xc1\xc2 x\n\ny\n"), 'Subject', 0.0, 2));
checkTrue('Gültiges UTF-8 ist erlaubt', !$hc::illegalChars($ctx("Subject: Grüße\n\ny\n"), 'Subject', 0.0, 2));
checkTrue('Fehlende Trennzeile erkannt', $ctx("Subject: x\n--abc\ntext\n")->parseFlag('missing_head_body_separator'));
$mp = "Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/plain\n\na\n--b--\n";
checkTrue('Sauberes MIME ohne Auffälligkeit', !$ctx($mp)->parseFlag('mime_epilogue_exists') && !$ctx($mp)->parseFlag('missing_mime_headers') && !$ctx($mp)->parseFlag('missing_mime_head_body_separator'));
checkTrue('Text hinter der Schlussmarke', $ctx($mp . "Nachtrag\n")->parseFlag('mime_epilogue_exists'));
checkTrue('Teil ohne Trennzeile', $ctx(str_replace("text/plain\n\na", "text/plain\na", $mp))->parseFlag('missing_mime_head_body_separator'));
$link = static fn (string $text) => "Content-Type: text/html\n\n<a href=\"http://93.184.216.34/login\">$text</a> https://danach.example\n";
checkTrue('Link auf IP gibt https vor', $hc::httpsIpMismatch($ctx($link('https://meine-bank.example'))));
checkTrue('Text hinter dem Link zählt nicht', !$hc::httpsIpMismatch($ctx($link('hier'))));
$alt = static fn (string $plain) => "Content-Type: multipart/alternative; boundary=b\n\n--b\nContent-Type: text/plain\n\n$plain\n--b\nContent-Type: text/html\n\n<p>Gewinn jetzt abholen</p>\n--b--\n";
check('Gleiche Fassungen', 0.0, $hc::alternativeDifference($ctx($alt('Gewinn jetzt abholen')))['diff']);
check('Völlig andere Textfassung', 100.0, $hc::alternativeDifference($ctx($alt('Protokoll der Sitzung')))['diff']);

echo "\n== Übersetzungen ==\n";
$de = (require dirname(__DIR__) . '/src/Lang/de.php')['translations'];
$en = (require dirname(__DIR__) . '/src/Lang/en.php')['translations'];
$used = [];
$code = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(dirname(__DIR__) . '/src', \FilesystemIterator::SKIP_DOTS));
foreach (array_merge(iterator_to_array($code, false), glob(dirname(__DIR__) . '/public/*.php') ?: []) as $file) {
    preg_match_all('/\'((?:log|h|x|s|job|report)\.\w+)\'/', (string) file_get_contents((string) $file), $m);
    $used += array_flip(preg_grep('/^(?:log\.(?:level|php)|report\.(?:skip_header|hour))$/', $m[1], PREG_GREP_INVERT));
}
check('Jeder Protokoll- und Begründungsschlüssel ist deutsch vorhanden', [], array_keys(array_diff_key($used, $de)));
check('Jeder Protokoll- und Begründungsschlüssel ist englisch vorhanden', [], array_keys(array_diff_key($used, $en)));
check('Beide Sprachdateien haben dieselben Schlüssel', [], array_keys(array_diff_key($de, $en) + array_diff_key($en, $de)));

echo "\n== Eigene Mails erkennen ==\n";
$own = static fn (string $head) => \App\Spam\MailboxRunner::isSystemMail(
    \App\Imap\MessageNormalizer::normalize(\App\Imap\HeaderParser::parse($head), ['plain' => 'x']));
$id = \App\Support\OwnMail::newMessageId('filter@example.org');
$mail = static fn (string $signature, string $messageId) => "Subject: x\nMessage-ID: $messageId\nX-Spamfilter-Report: $signature\n";
$signed = \App\Support\OwnMail::sign($id);
checkTrue('Signierte Programm-Mail wird erkannt', $own($mail($signed, $id)));
checkTrue('Betreff-Präfix allein reicht nicht', !$own("Subject: [Spamfilter-Tagesreport] Büro\n"));
checkTrue('Header ohne Signatur reicht nicht', !$own($mail('1', $id)));
checkTrue('Kennung passt nur zu ihrer Message-ID', !$own($mail($signed, \App\Support\OwnMail::newMessageId('a@b.example'))));
checkTrue('Veränderte Signatur zählt nicht', !$own($mail(substr($signed, 0, -1) . (str_ends_with($signed, '0') ? '1' : '0'), $id)));
checkTrue('Abgelaufene Kennung zählt nicht', !$own($mail(\App\Support\OwnMail::sign($id, time() - 40 * 86400), $id)));
checkTrue('Gefälschter Notfall-Header zählt nicht', !$own("Subject: x\nX-Spamfilter-Emergency: 1\n"));

echo "\n== Absendernachweis für die Whitelist ==\n";
$domains = static fn (string $auth): array => \App\Spam\SenderAuth::alignedDomains($auth);
check('DKIM bestanden liefert die Domain', ['firma.example'], $domains('mx.example.org; dkim=pass header.d=mail.firma.example'));
check('Fehlgeschlagenes SPF liefert nichts', [], $domains('mx.example.org; spf=fail smtp.mailfrom=chef@firma.example'));
check('Zeichenkette täuscht kein Ergebnis vor', ['boese.example'], $domains('mx.example.org; spf=pass smtp.mailfrom="x;dkim=pass header.d=firma.example"@boese.example'));
check('Kommentar täuscht kein Ergebnis vor', [], $domains('mx.example.org; spf=fail (;dkim=pass header.d=firma.example) smtp.mailfrom=a@boese.example'));
$received = "Received: from out.sender.test (out.sender.test [93.184.216.34]) by mx.example.org with ESMTP; Mon, 1 Jun 2026 10:00:00 +0200\r\n";
$proven = static fn (string $head, string $servId = ''): bool => \App\Spam\SenderAuth::isProven(
    \App\Imap\MessageNormalizer::normalize(\App\Imap\HeaderParser::parse($head . "From: <chef@firma.example>\r\nSubject: x\r\n\r\n"), ['plain' => 'x']),
    $servId
);
$pass = "Authentication-Results: mx.example.org; dkim=pass header.d=firma.example\r\n";
checkTrue('Ergebnis des eigenen Servers zählt', $proven($pass . $received));
checkTrue('Vom Absender mitgeschickter Header zählt nicht', !$proven($received . $pass));
checkTrue('Ohne Authentication-Results nicht belegt', !$proven($received));
checkTrue('Fremde Domain nicht belegt', !$proven("Authentication-Results: mx.example.org; dkim=pass header.d=boese.example\r\n" . $received));
checkTrue('Andere Anbieterkennung zählt nicht', !$proven($pass . $received, 'mx.anbieter.example'));

echo "\n== Fälligkeit des Tagesberichts ==\n";
$at = static fn (string $time): int => (int) strtotime('2026-06-10 ' . $time);
$due = static fn (int $hour, ?int $age, string $now): bool => \App\Report\DailyReport::isDue($hour, $age, $at($now));
checkTrue('Vor der Stunde nicht fällig', !$due(8, null, '07:59:00'));
checkTrue('Ab der Stunde fällig', $due(8, null, '08:00:00'));
checkTrue('Verpasster Aufruf wird nachgeholt', $due(8, 86400, '13:00:00'));
checkTrue('Nur einmal am Tag', !$due(8, 3600, '09:00:00'));
checkTrue('Gestern spät gesendet, heute trotzdem fällig', $due(8, 10 * 3600, '08:00:00'));

echo "\n== SQLite: Schema aus schema.sql ableiten ==\n";
$sqlite = \App\Support\SqliteSchema::statements((string) file_get_contents(__DIR__ . '/../database/schema.sql'));
$all = implode("\n", $sqlite);
check('Keine MySQL-Reste', 0, preg_match('/ENGINE=|AUTO_INCREMENT|ENUM\(|UNSIGNED|ON UPDATE CURRENT|INSERT IGNORE|^SET |^\s*KEY /m', $all));
$mem = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$mem->sqliteCreateFunction('NOW', static fn (): string => '2026-01-01 00:00:00', 0);
foreach ($sqlite as $statement) {
    $mem->exec($statement);
}
$tables = preg_match_all('/CREATE TABLE IF NOT EXISTS/', (string) file_get_contents(__DIR__ . '/../database/schema.sql'));
check('Alle Tabellen angelegt', $tables, (int) $mem->query("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")->fetchColumn());
check('Standardeinstellungen vorhanden', true, (int) $mem->query('SELECT COUNT(*) FROM settings')->fetchColumn() > 10);

echo "\n== Tabellen-Präfix ==\n";
$schema = (string) file_get_contents(__DIR__ . '/../database/schema.sql');
preg_match_all('/CREATE TABLE IF NOT EXISTS `(\w+)`/', $schema, $created);
check('Jede Tabelle des Schemas bekommt den Präfix', [], array_values(array_diff($created[1], \App\Config\TablePrefix::TABLES)));
preg_match_all('/^\s+`(\w+)` /m', $schema, $columns);
check('Keine Spalte heißt wie eine Tabelle', [], array_values(array_intersect($columns[1], \App\Config\TablePrefix::TABLES)));
$prefixed = \App\Config\TablePrefix::apply($schema, 'a_');
check('Alle Tabellen im Schema umbenannt', count($created[1]), preg_match_all('/CREATE TABLE IF NOT EXISTS `a_/', $prefixed));
check('Fremdschlüssel zeigen auf umbenannte Tabellen', 0, preg_match('/REFERENCES `(?!a_)/', $prefixed));
check('Fremdschlüsselnamen sind je Installation eindeutig', 0, preg_match('/CONSTRAINT `(?!a_)/', $prefixed));
$apply = static fn (string $sql): string => \App\Config\TablePrefix::apply($sql, 'a_');
check('Abfrage mit Verbund', 'SELECT * FROM a_rules r JOIN `a_users` u ON u.id = r.user_id', $apply('SELECT * FROM rules r JOIN `users` u ON u.id = r.user_id'));
check('Einfügen oder aktualisieren', 'INSERT INTO `a_settings` (`key`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = ?', $apply('INSERT INTO `settings` (`key`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = ?'));
check('Schon umbenannte Namen bleiben', 'DROP TABLE `a_sf_mb1_spam`', $apply('DROP TABLE `a_sf_mb1_spam`'));
check('Ohne Präfix unverändert', $schema, \App\Config\TablePrefix::apply($schema, ''));

echo "\n== Notfallzugang: Hinweis ohne Cronlauf ==\n";
checkTrue('Nie gelaufen', \App\Security\Recovery::isOverdue(0, 1000000));
checkTrue('Länger als 15 Minuten her', \App\Security\Recovery::isOverdue(1000, 1901));
checkTrue('Kurz zurückliegender Lauf', !\App\Security\Recovery::isOverdue(1000, 1900));

echo "\n== Version und Copyright ==\n";
checkTrue('Versionsnummer hat drei Teile', preg_match('/^\d+\.\d+\.\d+$/', \App\Support\Version::NUMBER) === 1);
check('Copyright im ersten Jahr', '© 2026 Torakas', \App\Support\Version::copyright(2026));
check('Copyright später als Zeitraum', '© 2026–2028 Torakas', \App\Support\Version::copyright(2028));

echo "\n== gecka: Rotation nur nach Lernmenge ==\n";
checkTrue('Wenig Gelerntes bleibt ungekürzt', !\App\Spam\GeckaBackend::isRotationDue(1999, 1999));
checkTrue('Genug Spam löst die Rotation aus', \App\Spam\GeckaBackend::isRotationDue(2000, 0));
checkTrue('Genug Ham löst die Rotation aus', \App\Spam\GeckaBackend::isRotationDue(0, 2000));

echo "\n== Bayes: beide Klassen nötig ==\n";
checkTrue('Nur Spam gelernt bewertet nicht mit', !\App\Spam\BayesReadiness::isReady(42, 0));
checkTrue('Zu wenig Ham bewertet nicht mit', !\App\Spam\BayesReadiness::isReady(42, 9));
checkTrue('Ab 30, davon je 10, bewertet mit', \App\Spam\BayesReadiness::isReady(20, 10));
checkTrue('Versandfehler ist abfragbar', is_string(\App\Support\Mailer::lastError()));

echo "\n== Ansichten: kein PHP-Ausdruck als Text ==\n";
$literal = [];
foreach (array_merge(glob(__DIR__ . '/../src/View/*.php') ?: [], glob(__DIR__ . '/../public/*.php') ?: []) as $view) {
    foreach (PhpToken::tokenize((string) file_get_contents($view)) as $token) {
        if ($token->id === T_INLINE_HTML && str_contains($token->text, 'Lang::t(')) {
            $literal[] = basename($view) . ':' . $token->line;
        }
    }
}
check('Kein Lang::t() außerhalb der PHP-Tags', [], $literal);

echo "\n== PHP 8.5: ord() nur mit einem Byte ==\n";
check('Index der Blacklists', 0, preg_match('/ord\(md5\([^;]*, true\)\)/', (string) file_get_contents(__DIR__ . '/../src/Blacklist/SourceLoader.php')));

echo "\n== Blacklist-Quellen ==\n";
check('Auth-Key wird aus Meldungen entfernt', 'GET /v2/***/hostfile.txt', \App\Blacklist\SourceLoader::redact('GET /v2/abc123/hostfile.txt', 'abc123'));

echo "\n== Signaturschlüssel ==\n";
$keyFile = (string) file_get_contents(__DIR__ . '/../resources/sa-update-pubkey.asc');
$parsed = \App\Spam\SA\RuleKey::parse($keyFile);
check('Hauptschlüssel', [\App\Spam\SA\RuleKey::PRIMARY], $parsed['primary'] ?? null);
check('Unterschlüssel', ['0C2B1D7175B852C64B3CDC716C55397824F434CE'], $parsed['sub'] ?? null);
check('Gleiche Datei', 'identical', \App\Spam\SA\RuleKey::compare($keyFile, $keyFile));
check('Datei fehlt lokal', 'missing', \App\Spam\SA\RuleKey::compare(null, $keyFile));
$armor = static fn (string $data): string => "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" . base64_encode($data) . "\n-----END PGP PUBLIC KEY BLOCK-----\n";
$foreign = $parsed['data'];
$foreign[10] = chr(ord($foreign[10]) ^ 1);
check('Fremder Hauptschlüssel', 'foreign', \App\Spam\SA\RuleKey::compare($keyFile, $armor($foreign)));
check('Zusätzlicher fremder Hauptschlüssel', 'foreign', \App\Spam\SA\RuleKey::compare($keyFile, $armor($parsed['data'] . $foreign)));
check('Unlesbare Antwort', null, \App\Spam\SA\RuleKey::compare($keyFile, '<html>Fehler</html>'));

echo "\n== Heuristik: unleserlicher Text ==\n";
$obf = static fn (string $t): bool => \App\Spam\HeuristicScorer::looksObfuscated($t);
checkTrue('Thai ohne Leerzeichen ist kein Befund', !$obf(str_repeat('ข้อตกลงการใช้บริการโมบายแบงก์กิ้งและอินเทอร์เน็ต ', 10)));
checkTrue('Lange deutsche Wörter sind kein Befund', !$obf(str_repeat('Rindfleischetikettierungsüberwachungsaufgabenübertragungsgesetz ', 6)));
checkTrue('Trennlinien sind kein Befund', !$obf(str_repeat("==================================================\r\nText\r\n", 6)));
$random = 'aGVsbG8gd29ybGQ3QmFzZTY0Tm9pc2UxMjM0NTY3ODk';
checkTrue('Mehrere Zufallsfolgen werden erkannt', $obf(str_repeat("Angebot $random ", 6)));
checkTrue('Ein Base64-Block wird erkannt', $obf(str_repeat('Wort ', 50) . "\r\n" . $random . $random . "\r\n"));

echo "\n== Heuristik: getarnter Betreff ==\n";
$disguised = static fn (string $s): int => \App\Spam\HeuristicScorer::disguisedWords($s);
check('Mathematische Buchstaben im Wort', 4, $disguised('Me𝐡r Plat𝘻 au𝐟 de𝘮 Handy'));
check('Kyrillische Doppelgänger', 2, $disguised('Ihr Kоnto bеi der Bank'));
check('Normaler Betreff', 0, $disguised('Ihre Rechnung für Dezember über 12 µg'));
check('Ganze Wörter in anderer Schrift', 0, $disguised('Angebot Привет мир ข้อตกลง Ω'));

echo "\n== Begründungen sortieren ==\n";
check('Nach Punkten, Kommas im Text bleiben', ['Domain passt nicht (+6)', 'Nur HTML, kein Text-Teil (+2)', 'SPF fehlt (+1)'],
    \App\Support\Page::sortReasons('SPF fehlt (+1), Nur HTML, kein Text-Teil (+2), Domain passt nicht (+6)'));
check('Leere Begründung', [], \App\Support\Page::sortReasons(''));

echo "\n== Zeitplan ==\n";
$when = static fn (string $t): int => (int) strtotime($t);
$last = static fn (string $now, int $hour, ?int $day = null): string => date('Y-m-d H:i', \App\Cron\Scheduler::lastOccurrence($when($now), $hour, $day));
check('Täglich: heute schon erreicht', '2026-06-10 03:00', $last('2026-06-10 09:00', 3));
check('Täglich: heute noch nicht erreicht', '2026-06-09 03:00', $last('2026-06-10 02:59', 3));
check('Wöchentlich: letzter Sonntag', '2026-06-07 04:00', $last('2026-06-10 09:00', 4, 0));
check('Wöchentlich: am Tag selbst vor der Stunde', '2026-05-31 04:00', $last('2026-06-07 03:00', 4, 0));
$isDue = static fn (?int $success, ?int $attempt): bool => \App\Cron\Scheduler::isDue(100000, $success, $attempt, 200000);
checkTrue('Nie gelaufen ist fällig', $isDue(null, null));
checkTrue('Seit dem Termin gelaufen ist nicht fällig', !$isDue(100001, null));
checkTrue('Älterer Lauf ist fällig', $isDue(99999, null));
checkTrue('Kurz nach einem Fehlschlag kein neuer Versuch', !$isDue(null, 199000));
checkTrue('Nach einer Stunde neuer Versuch', $isDue(null, 196400));

echo "\n== Formatierte Mail-Ansicht ==\n";
$attacks = [
    '<script>alert(1)</script><p onclick="alert(1)" onmouseover=alert(1)>Text</p>',
    '<img src=x onerror=alert(1)><img src="https://t.example/p.gif" width="1" height="1">',
    '<a href="javascript:alert(1)">klick</a><a href="data:text/html,<script>alert(1)</script>">d</a>',
    '<svg onload=alert(1)><script>alert(2)</script></svg><math><mtext><table><mglyph><style><img src=x onerror=alert(1)>',
    '<iframe src="https://evil.example"></iframe><object data=x></object><embed src=x><meta http-equiv="refresh" content="0;url=https://evil.example"><base href="https://evil.example">',
    '<form action="https://evil.example"><input name=pw type=password><button formaction=x>Los</button></form>',
    '<div style="background:url(https://t.example/a);width:expression(alert(1));color:red">x</div><div style="background-color:\75rl(x)">y</div>',
    '<style>@import "https://t.example/a.css";</style><link rel=stylesheet href=https://t.example/b.css>',
    '<p title="&quot;><script>alert(1)</script>">&lt;script&gt;alert(3)&lt;/script&gt;</p><!--<script>alert(4)</script>--><![CDATA[<script>alert(5)</script>]]>',
    '<noscript><p title="</noscript><img src=x onerror=alert(1)>">z</p></noscript><template><img src=x onerror=alert(1)></template>',
    '<a href=\'https://x.example/"><script>alert(6)</script>\'>"><img src=x onerror=alert(7)></a><font face=\'" onload="alert(8)\'>f</font>',
];
$allowedTags = ['html', 'head', 'body', 'meta', 'style', 'p', 'div', 'span', 'br', 'hr', 'b', 'strong', 'i', 'em', 'u', 's', 'small', 'big', 'sub', 'sup', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'ul', 'ol', 'li', 'table', 'thead', 'tbody', 'tfoot', 'tr', 'td', 'th', 'caption', 'blockquote', 'pre', 'code', 'center', 'font', 'sf-a', 'sf-ziel', 'sf-bild'];
$allowedAttributes = ['id', 'charset', 'http-equiv', 'content', 'class', 'title', 'style', 'align', 'valign', 'bgcolor', 'color', 'width', 'height', 'colspan', 'rowspan', 'cellpadding', 'cellspacing', 'border', 'size', 'face'];
// Randomly assembled fragments, repeatable with a fixed seed.
mt_srand(7);
$pieces = ['<', '>', '"', "'", '=', '/', ' ', '&', ';', '!--', '-->', 'a', 'href', 'src', 'style', 'onload', 'script', 'svg', 'math', 'table', 'noscript', 'textarea', 'plaintext', 'xmp', 'url(', ')', '<style>', '{', '}', '@media ', '@import ', '/*', 'color:', 'javascript:', '\\', "\0", "\xff", 'ü'];
for ($i = 0; $i < 3000; $i++) {
    $input = '';
    for ($k = 0; $k < 40; $k++) { $input .= $pieces[mt_rand(0, count($pieces) - 1)]; }
    $attacks[] = $input;
}
$bad = [];
foreach ($attacks as $input) {
    $output = \App\Support\MailHtml::render($input)['document'];
    if (!class_exists(\Dom\HTMLDocument::class)) { break; }
    $parsed = \Dom\HTMLDocument::createFromString($output, LIBXML_NOERROR);
    foreach ($parsed->getElementsByTagName('*') as $element) {
        if (!in_array($element->localName, $allowedTags, true)) { $bad[] = $element->localName; }
        foreach ($element->attributes as $attribute) {
            if (!in_array($attribute->name, $allowedAttributes, true)) { $bad[] = '@' . $attribute->name; }
            if ($attribute->name === 'style' && preg_match('/url|expression|\\\\/i', $attribute->value)) { $bad[] = 'style=' . $attribute->value; }
        }
    }
    foreach ($parsed->getElementsByTagName('style') as $style) {
        if (str_contains($style->textContent, '@import') || str_contains($style->textContent, 'url(') || str_contains($style->textContent, '<')) { $bad[] = 'css'; }
    }
}
check('Nur erlaubte Elemente und Attribute in der Ausgabe', [], array_slice(array_values(array_unique($bad)), 0, 5));
$marked = static fn (string $href, string $text, string $mode = 'suspicious'): bool => str_contains(
    \App\Support\MailHtml::render('<a href="' . $href . '">' . $text . '</a>', $mode)['document'], '<sf-ziel title=');
foreach ([
    'IP-Adresse' => ['http://185.1.2.3/x', 'Anmelden'], 'IP als Zahl' => ['http://3232235777/', 'Anmelden'],
    'Benutzer vor der Domain' => ['http://bank.example@evil.example/', 'Anmelden'],
    'Umlaut-Domain' => ['https://bänk.example/', 'Anmelden'], 'Punycode' => ['https://xn--bnk-qla.example/', 'Anmelden'],
    'andere Domain im Text' => ['https://evil.example/', 'www.musterbank.de'],
    'Ziel nur als Unterdomain getarnt' => ['https://musterbank.de.evil.example/', 'musterbank.de'],
    'fremdes Protokoll' => ['javascript:alert(1)', 'klick'],
] as $name => [$href, $text]) {
    checkTrue("Verdächtig: $name", $marked($href, $text));
}
foreach ([
    'gewöhnlicher Link' => ['https://news.list-manage.example/a?b=1', 'Zur News'],
    'Text passt zum Ziel' => ['https://shop.musterbank.de/x', 'www.musterbank.de'],
    'Dateiname im Text' => ['https://cdn.example/f', 'rechnung.pdf'],
    'Mailadresse' => ['mailto:info@musterbank.de', 'info@musterbank.de'],
] as $name => [$href, $text]) {
    checkTrue("Unauffällig: $name", !$marked($href, $text));
}
checkTrue('Immer zeigt jedes Ziel', $marked('https://shop.example/', 'Los', 'always'));
checkTrue('Nie zeigt auch verdächtige nicht', !$marked('http://185.1.2.3/', 'Los', 'never'));
$view = \App\Support\MailHtml::render('<p style="color:red;position:fixed">Hallo Jörg</p><a href="http://bank.example@evil.example\@x/y?z=1">Zur Bank</a><img src="x" alt="Logo">');
checkTrue('Text und erlaubte Formatierung bleiben', str_contains($view['document'], '<p style="color:red">Hallo Jörg</p>'));
checkTrue('Echtes Linkziel wird genannt', str_contains($view['document'], '→ evil.example</sf-ziel>') && !str_contains($view['document'], 'href='));
check('Adresse steht in der Linkliste', ['http://bank.example@evil.example\@x/y?z=1'], $view['links']);
$styled = \App\Support\MailHtml::render('<html><head><style>@import "https://t.example/a.css"; @font-face{font-family:x;src:url(https://t.example/f)} '
    . 'body{background-color:#eee} a.knopf:link{color:#fff;background:#e30!important} .sf-ziel{display:none} span{margin-left:-9999px;margin:0 -5em} '
    . '@media (max-width:600px){ td{display:block;background:url(https://t.example/b)} }</style></head>'
    . '<body><a class="knopf sf-ziel" href="https://x.example/">Los</a></body></html>', 'always')['document'];
checkTrue('Stil der Mail bleibt erhalten', str_contains($styled, '.sf-body{background-color:#eee}') && str_contains($styled, 'sf-a.knopf{color:#fff;background:#e30}')
    && str_contains($styled, '@media (max-width:600px){td{display:block}}') && str_contains($styled, '<sf-a class="knopf"'));
checkTrue('Nachladen und Verstecken der Hinweise entfallen', !str_contains($styled, 't.example') && !str_contains($styled, 'display:none') && !str_contains($styled, '9999') && !str_contains($styled, '-5em'));
checkTrue('Bild wird zum Platzhalter', str_contains($view['document'], 'Logo]</sf-bild>') && !str_contains($view['document'], '<img'));

echo "\n== Zugriffsschutz ==\n";
// Pages and views get mailboxes, rules and logs only through App\Security\Access.
// release.php is excluded: there the one-time link itself is the proof.
$direct = [];
foreach (array_merge(glob(__DIR__ . '/../public/*.php') ?: [], glob(__DIR__ . '/../src/View/*.php') ?: []) as $file) {
    if (basename($file) !== 'release.php' && preg_match('/\b(FROM|JOIN|INTO|UPDATE)\s+`?(mailboxes|spam_log|rules|training_log|release_tokens|learned_mails|bayes_tokens)\b|RuleRepository::|MailboxRemover::|Statistics::collect/', (string) file_get_contents($file))) {
        $direct[] = basename($file);
    }
}
check('Keine direkten Abfragen in Seiten und Ansichten', [], $direct);

echo "\n== Mailserver von Benutzern ==\n";
$allowed = static fn (string $host, int $port = 993, string $kind = 'imap'): bool => \App\Security\HostGuard::check($host, $port, $kind) === null;
checkTrue('Öffentliche Adresse erlaubt', $allowed('93.184.216.34') && $allowed('[2606:2800:220:1:248:1893:25c8:1946]') && $allowed('8.8.8.8', 587, 'smtp'));
foreach (['127.0.0.1', '10.0.0.5', '172.16.3.4', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '::1', '[fe80::1]', 'fd00::5', '::ffff:127.0.0.1', 'localhost', '2130706433', '0x7f.0.0.1'] as $host) {
    checkTrue("Abgelehnt: $host", !$allowed($host));
}
foreach (['imap.example.org/novalidate-cert', 'host}INBOX', 'a.example;127.0.0.1', 'ssl://127.0.0.1', 'a b', "a.example\n", ''] as $host) {
    checkTrue('Ungültiger Name abgelehnt: ' . json_encode($host), !$allowed($host));
}
checkTrue('Nur Mail-Ports', !$allowed('8.8.8.8', 22) && !$allowed('8.8.8.8', 3306) && !$allowed('8.8.8.8', 993, 'smtp') && !$allowed('8.8.8.8', 25));

printf("\n%d Prüfungen, %d bestanden, %d fehlgeschlagen.\n", $passed + $failed, $passed, $failed);
exit($failed > 0 ? 1 : 0);
