<?php
// Run through the web installer, sign in and write in parallel.
declare(strict_types=1);

$fail = 0;
function t(string $n, mixed $exp, mixed $act): void { global $fail; if ($exp === $act) { echo "  ok   $n\n"; } else { $fail++; echo "  FEHL $n: erwartet " . json_encode($exp) . ', erhalten ' . json_encode($act) . "\n"; } }

// Second call of this file: a concurrent writer.
if (($argv[1] ?? '') === 'worker') {
    require '/app/src/bootstrap.php';
    $errors = 0;
    for ($i = 0; $i < 200; $i++) {
        try {
            \App\Config\Settings::set("conc.{$argv[2]}.$i", 'x');
            \App\Config\Database::execute('INSERT INTO `audit_log` (`action`) VALUES (?)', ['conc']);
            \App\Config\Database::fetchValue('SELECT COUNT(*) FROM `audit_log`');
        } catch (\Throwable) {
            $errors++;
        }
    }
    echo $errors;
    exit;
}

$sqlite = getenv('DB_DRIVER') === 'sqlite';
// Server without the test environment variables: what counts is what the installer writes.
$server = proc_open(['php', '-S', '127.0.0.1:8080', '-t', '/app/public'], [1 => ['file', '/tmp/s.log', 'a'], 2 => ['file', '/tmp/s.log', 'a']], $pipes, null, ['PATH' => (string) getenv('PATH')]);
sleep(1);
function http(string $path, ?array $post = null): array {
    $h = curl_init('http://127.0.0.1:8080/' . $path);
    curl_setopt_array($h, [CURLOPT_RETURNTRANSFER => true, CURLOPT_COOKIEJAR => '/tmp/jar', CURLOPT_COOKIEFILE => '/tmp/jar']);
    if ($post !== null) { curl_setopt($h, CURLOPT_POSTFIELDS, http_build_query($post)); }
    $body = (string) curl_exec($h); curl_setopt($h, CURLOPT_COOKIELIST, 'FLUSH');
    preg_match('/name="_csrf" value="([a-f0-9]+)"/', $body, $m);
    return ['status' => curl_getinfo($h, CURLINFO_RESPONSE_CODE), 'body' => $body, 'csrf' => $m[1] ?? ''];
}

echo "== Installer ==\n";
t('Installer erreichbar', 200, http('install.php')['status']);
$token = trim((string) file_get_contents('/app/config/.install.token'));
$form = http("install.php?token=$token&lang=de");
t('Auswahl der Datenbank', true, str_contains($form['body'], 'name="db_type"'));
$done = http("install.php?token=$token&lang=de", ['token' => $token, 'db_type' => $sqlite ? 'sqlite' : 'mysql',
    'db_host' => $sqlite ? 'localhost' : getenv('DB_HOST'), 'db_port' => '3306', 'db_prefix' => $sqlite ? '' : (string) getenv('DB_PREFIX'),
    'db_name' => $sqlite ? '' : getenv('DB_NAME'), 'db_user' => $sqlite ? '' : getenv('DB_USER'), 'db_pass' => $sqlite ? '' : getenv('DB_PASS'),
    'password' => 'ein-langes-testpasswort', 'password2' => 'ein-langes-testpasswort']);
t('Installation abgeschlossen', true, is_file('/app/config/installed.lock'));
$config = is_file('/app/config/local.php') ? require '/app/config/local.php' : [];
t('Konfiguration passt zur Wahl', $sqlite ? 'sqlite' : null, $config['DB_DRIVER'] ?? null);
if (!$sqlite) {
    $prefix = (string) ($config['DB_PREFIX'] ?? '');
    t('Präfix erzeugt oder übernommen', true, getenv('DB_PREFIX') ? $prefix === getenv('DB_PREFIX') : preg_match('/^sf[0-9a-f]{4}_$/', $prefix) === 1);
    // Second run with the same prefix: overwrite nothing.
    $before = file_get_contents('/app/config/local.php');
    unlink('/app/config/installed.lock');
    http('install.php');
    $again = trim((string) file_get_contents('/app/config/.install.token'));
    $second = http("install.php?token=$again&lang=de", ['token' => $again, 'db_type' => 'mysql',
        'db_host' => getenv('DB_HOST'), 'db_port' => '3306', 'db_prefix' => $prefix,
        'db_name' => getenv('DB_NAME'), 'db_user' => getenv('DB_USER'), 'db_pass' => getenv('DB_PASS'),
        'password' => 'ein-anderes-passwort', 'password2' => 'ein-anderes-passwort']);
    t('Belegter Präfix wird abgelehnt', true, str_contains($second['body'], 'schon belegt'));
    t('Konfiguration bleibt unangetastet', true, file_get_contents('/app/config/local.php') === $before && !is_file('/app/config/installed.lock'));
    touch('/app/config/installed.lock');
}
if ($sqlite) {
    t('Datenbankdatei nur für den Besitzer', '0600', substr(sprintf('%o', fileperms('/app/storage/db/spamfilter.sqlite')), -4));
    t('Web-Zugriff auf das Verzeichnis gesperrt', true, is_file('/app/storage/db/.htaccess'));
}
t('Schema bleibt für Updates', false, str_contains($done['body'], 'database/schema.sql'));
$p = http('login.php');
http('login.php', ['_csrf' => $p['csrf'], 'action' => 'login', 'username' => 'admin', 'password' => 'ein-langes-testpasswort']);
// Without a second factor everything stays locked: set it up through the page.
require_once '/app/src/Security/Totp.php';
$p = http('security.php');
$setup = http('security.php', ['_csrf' => $p['csrf'], 'action' => 'start_2fa']);
preg_match('~<span class="mono">([A-Z2-7]+)=*</span>~', $setup['body'], $m);
http('security.php', ['_csrf' => $setup['csrf'], 'action' => 'confirm_2fa', 'code' => \App\Security\Totp::codeAt($m[1] ?? '', time())]);
$broken = [];
$check = static function (string $who, array $names) use (&$broken): void {
    foreach ($names as $name) {
        $page = http("$name.php");
        if ($page['status'] !== 200 || preg_match('/(Warning|Fatal error|Deprecated):|Uncaught/', $page['body'])) { $broken[] = "$who $name {$page['status']}"; }
    }
};
$check('admin', ['index', 'settings', 'status', 'rules', 'log', 'security', 'users']);
// Like the web server: take the key the installer has written.
putenv('APP_ENCRYPTION_KEY');
unset($_ENV['APP_ENCRYPTION_KEY'], $_SERVER['APP_ENCRYPTION_KEY']);
require '/app/tools/e2e/helpers.php';
// The admin changes their login name on the Users page; nothing else about their account can be done there.
$admin = static fn (): array => \App\Security\Users::admin();
$post = static function (array $fields) use ($admin): void {
    $p = http('users.php');
    http('users.php', ['_csrf' => $p['csrf'], 'user_id' => $admin()['id']] + $fields);
};
$post(['action' => 'toggle']);
t('Admin lässt sich nicht sperren', 1, (int) $admin()['active']);
$post(['action' => 'rename', 'username' => 'chefin.sf']);
t('Admin umbenannt', 'chefin.sf', (string) $admin()['username']);
t('Anmeldung nur noch mit dem neuen Namen', true, \App\Security\Users::findByLogin('admin') === null && \App\Security\Users::findByLogin('Chefin.SF') !== null);
$user = makeUser('nutzer', 'ein-langes-nutzerpasswort');
signInAs('http', 'nutzer', 'ein-langes-nutzerpasswort', $user['secret']);
$check('nutzer', ['index', 'messages', 'mailboxes', 'train', 'rules', 'log', 'security']);
t('Anmeldung und alle Seiten', [], $broken);
proc_terminate($server);

echo "== Gleichzeitiges Schreiben ==\n";
$workers = [];
foreach (range(1, 6) as $n) { $workers[] = popen('php ' . escapeshellarg(__FILE__) . " worker $n", 'r'); }
$errors = array_sum(array_map(static fn ($h): int => (int) stream_get_contents($h), $workers));
require_once '/app/src/bootstrap.php';
t('Sechs Prozesse ohne Fehler', 0, $errors);
t('Alle Zeilen geschrieben', 1200, (int) \App\Config\Database::fetchValue("SELECT COUNT(*) FROM `audit_log` WHERE `action` = 'conc'"));

echo $fail ? "$fail FEHLGESCHLAGEN\n" : "ALLES BESTANDEN\n";
exit($fail ? 1 : 0);
