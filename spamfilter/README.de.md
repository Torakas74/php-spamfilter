# Spamfilter – Installation und Betrieb

[English](README.md)

> **Schnellweg mit Web-Installer:** Alles per FTP hochladen, im Browser
> `https://deine-domain.de/spamfilter/public/install.php` öffnen, Datenbank-Zugang,
> Basis-URL und Admin-Passwort eingeben → Ordner, `config/local.php`, Schlüssel,
> Tabellen und Admin-Hash werden automatisch angelegt. Danach `public/install.php`
> per FTP löschen. Die manuelle Variante steht in den Abschnitten 2–8.

Mehrere Benutzer mit eigenen Postfächern, Spam-Erkennung mit Bayes, Heuristik,
Blacklists und DNSBL. Läuft auf Shared Hosting mit PHP 8.2–8.5, MySQL und
IMAP — ohne Root-Zugriff, ohne SpamAssassin-Installation und ohne `exec()`.
Ausgewählte SpamAssassin-Regeln sind in PHP umgesetzt.

---

## 1. Voraussetzungen

| Komponente | Anforderung | Hinweis |
|---|---|---|
| PHP | 8.2 oder neuer (empfohlen **8.3**) | ab 8.4 liegt `ext-imap` nur noch per PECL vor — dann greift der reine PHP-Treiber |
| Erweiterungen | `ext-intl`, `ext-mbstring`, `ext-openssl`, `ext-pdo`, `ext-json`; `ext-imap` optional (sonst reiner PHP-Treiber) | `ext-intl` fehlt → Bayes-Backend `gecka` entfällt, Rückfall auf `byjg`/`custom` |
| Composer | 2.x | empfohlen; ohne Composer siehe Abschnitt 7 |
| Datenbank | MariaDB 10.4+ / MySQL 5.7 oder 8.x, alternativ SQLite | SQLite siehe Abschnitt 5 |
| IMAP | Port 993 (SSL) beim Mailprovider | Zugangsdaten werden pro Postfach eingetragen |
| Cronjob | alle 5 bis 15 Minuten | im Cron-Panel des Hosters (Kommando oder URL, siehe Abschnitt 9) |
| HTTPS | vorhanden | wird per `.htaccess` erzwungen |

---

## 2. Dateien hochladen und Verzeichnisse

Lade den Inhalt des Ordners `spamfilter/` **komplett in ein Verzeichnis** auf dem
Server, einschließlich der beiden `.htaccess`-Dateien. Alles bleibt zusammen:

```
spamfilter/            Installationsverzeichnis
├── .htaccess          sperrt alles außer public/
├── public/            einziger Ordner, der aus dem Web erreichbar sein soll
├── src/  bin/  database/  resources/  vendor/
├── config/            Zugangsdaten und Schlüssel
└── storage/           Listen, Protokolle, temporäre Dateien
```

- **Am sichersten:** Die Domain oder Subdomain zeigt direkt auf `…/spamfilter/public`.
  Dann sind `config/`, `storage/` und der Quellcode gar nicht aus dem Web erreichbar.
- **Geht das nicht** und die Domain zeigt auf das Installationsverzeichnis, sperrt
  die `.htaccess` darin alles außer `public/` (Apache mit `mod_rewrite`).
  Prüfe das einmal: `https://deine-domain.de/storage/` und `…/config/` müssen
  mit „403 Forbidden“ antworten.

**Mit dem Web-Installer musst du nichts weiter anlegen:** Er erzeugt `config/`
und die Unterordner von `storage/` selbst. Der Webserver braucht Schreibrechte
dafür.

Nur bei der manuellen Einrichtung im Installationsverzeichnis ausführen:

```bash
mkdir -p config storage/lists storage/background storage/bayes storage/locks storage/logs storage/tmp
chmod 750 config storage storage/*
```

---

## 3. Konfiguration

Auf Shared Hosting sind Environment-Variablen selten verfügbar. Lege deshalb
`config/local.php` an (nicht über den Browser abrufbar):

```php
<?php
return [
    'APP_ENCRYPTION_KEY' => '<Ausgabe von Schritt 4>',
    'DB_HOST'   => 'localhost',
    'DB_PORT'   => 3306,
    'DB_NAME'   => 'spamfilter',
    'DB_USER'   => 'spamfilter',
    'DB_PASS'   => 'geheim',
    // 'DB_PREFIX' => 'sf_',   // optional, siehe unten
    'APP_BASE_URL' => 'https://example.org/spamfilter',
    'APP_TIMEZONE' => 'Europe/Berlin',
];
```

Alternativ (bevorzugt, wenn möglich) als echte Environment-Variablen setzen —
sie haben Vorrang vor der Datei.

### Mehrere Installationen in einer Datenbank

Mit `DB_PREFIX` (Buchstaben, Ziffern, `_`, höchstens 20 Zeichen; nur
MariaDB/MySQL) heißen alle Tabellen dieser Installation z. B. `sf_mailboxes`.
So können mehrere Installationen nebeneinander in derselben Datenbank laufen.
Bei einer Neuinstallation erzeugt der Installer selbst einen (z. B. `sf3a9c_`,
im Formular änderbar) und bricht ab, wenn er schon belegt ist. Dasselbe Postfach darf nicht in zwei
Installationen gleichzeitig aktiv sein.

Bei einer bestehenden Installation reicht der Eintrag allein nicht: Die
Tabellen müssen im selben Zug umbenannt werden (vorher sichern, währenddessen
Cronjob und Weboberfläche anhalten), etwa
`RENAME TABLE mailboxes TO sf_mailboxes, settings TO sf_settings, …;`.

---

## 4. Verschlüsselungsschlüssel erzeugen

```bash
php -r "echo base64_encode(random_bytes(32)), PHP_EOL;"
```

Der Wert kommt nach `APP_ENCRYPTION_KEY`. **Nicht** ins Git, nicht ins
Webroot, nicht in die Datenbank. Mit diesem Schlüssel werden die
IMAP-/SMTP-Passwörter und das TOTP-Geheimnis verschlüsselt.

---

## 5. MySQL-Datenbank und -Benutzer anlegen

```sql
CREATE DATABASE spamfilter CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'spamfilter'@'localhost' IDENTIFIED BY 'geheim';
GRANT SELECT, INSERT, UPDATE, DELETE ON spamfilter.* TO 'spamfilter'@'localhost';
FLUSH PRIVILEGES;
```

Kein `DROP`, kein `GRANT`, kein `FILE` — die Anwendung braucht nichts davon.

---

Postfächer dürfen nur öffentlich erreichbare Mailserver auf den üblichen Ports nutzen.
Steht dein Mailserver im eigenen Netz, ergänze in `config/local.php`
`'ALLOW_PRIVATE_MAIL_HOSTS' => true,`.

### Alternative: SQLite (ohne Datenbankserver)

Benötigt `ext-pdo_sqlite`. Im Installer „SQLite“ wählen oder in
`config/local.php` statt der `DB_*`-Zugangsdaten eintragen:

```php
'DB_DRIVER' => 'sqlite',
// optional:
// 'DB_PATH'    => '/absoluter/pfad/spamfilter.sqlite',  // Standard: storage/db/
// 'DB_JOURNAL' => 'delete',                             // falls storage/ auf einem Netzlaufwerk liegt
```

Datei und Tabellen entstehen beim ersten Aufruf; Abschnitt 6 entfällt.

- Die Datei darf **nicht über den Browser abrufbar** sein (Domain auf `public/`
  zeigen lassen; die mitgelieferte `.htaccess` sperrt den Rest). Sie enthält Passwort-Hash und
  verschlüsselte Zugangsdaten.
- `database/schema.sql` auf dem Server lassen: daraus werden auch spätere
  Schemaänderungen übernommen.
- Sicherung: nicht nur die `.sqlite`-Datei kopieren, solange die Anwendung läuft.
  `sqlite3 spamfilter.sqlite ".backup sicherung.sqlite"` liefert einen
  vollständigen Stand.
- Ein Wechsel zwischen MariaDB und SQLite übernimmt **keine Daten**.

---

## 6. Schema importieren

```bash
mysql -u spamfilter -p spamfilter < database/schema.sql
```

Das Schema legt alle Tabellen an (Postfächer, Protokoll, Einstellungen,
Audit-Log, Regeln, 2FA-Hilfstabellen, Freigabe-Links) und setzt die
Standardwerte.

---

## 7. Pakete installieren

Am besten **vor** dem Hochladen bzw. vor dem Aufruf des Installers:

```bash
composer install --no-dev
```

Kann auf dem Server kein Composer laufen, führe den Befehl auf einem anderen
Rechner aus und lade den Ordner `vendor/` mit hoch.

| Paket (wird mitinstalliert) | Wofür | ohne das Paket |
|---|---|---|
| `web-auth/webauthn-lib` | Passkeys | keine Passkeys; 2FA per App geht weiterhin |
| `bacon/bacon-qr-code` | QR-Code für die 2FA-Einrichtung | Schlüssel von Hand eingeben |
| `ezyang/htmlpurifier` | formatierte Mail-Ansicht | nur Quelltext |
| `phpmailer/phpmailer` | Versand über einen SMTP-Server | Versand über PHP `mail()`, SMTP-Einstellungen wirken nicht |

Zusätzlich möglich, mit `composer require <Paket>`:

| Paket (optional) | Wofür | ohne das Paket |
|---|---|---|
| `gecka/spamfilter` | Bayes mit Sprachhintergrundtabellen (braucht wenig Training) | eingebauter Bayes-Filter |
| `byjg/text-classifier` | Bayes nach Robinson-Fisher (PHP ≥ 8.3) | eingebauter Bayes-Filter |
| `ssilence/php-imap-client` | nativer IMAP-Treiber (braucht `ext-imap`) | reiner PHP-Treiber |

`php bin/setup.php` prüft die Umgebung und zeigt die passenden Befehle an.
Für `gecka` zusätzlich die Sprachhintergrundtabellen erzeugen:

```bash
vendor/bin/spamfilter-background --to=storage/background de en
```

---

## 8. Admin-Passwort setzen

```bash
php bin/init-admin.php
```

Mindestens 12 Zeichen, Argon2id. Es gibt kein Standardpasswort. Der
Anmeldename ist `admin`; er lässt sich später unter **Benutzer** ändern.

---

## 9. Cronjobs einrichten

**Variante A – Web-Cron über URL (empfohlen überall dort, wo
der Hoster nur eine URL aufrufen kann):** Nach dem Login unter
**Einstellungen → „Cronjobs über die Webseite (HTTP)“** stehen der
Cronjob-Schlüssel und je Job die fertige Adresse (`…/cron.php?job=…&token=…`)
sowie eine `curl`-Kommandozeile mit Header `X-Cron-Key`. **Ein Cronjob
genügt:** `cron` alle 15 Minuten. Er erledigt die übrigen Aufgaben mit, sobald
sie laut **Einstellungen → Zeitplan** fällig sind (höchstens eine je Aufruf,
dazu der Tagesbericht). Ohne gültigen Schlüssel
antwortet `public/cron.php` mit HTTP 403, nach 10 Fehlversuchen je IP in
15 Minuten mit HTTP 429. In **Status → Cronjobs** siehst du je Job den letzten
Lauf (Zeit, Ergebnis, Quelle: Web-Cron/Oberfläche/CLI) und kannst ihn mit
„Jetzt ausführen“ testen. „Neuen Schlüssel erzeugen“ macht den alten sofort
ungültig — die Adressen beim Hoster dann neu eintragen. Optional akzeptiert
`config/local.php` zusätzlich einen eigenen Schlüssel `'APP_CRON_KEY' => '…'`
(mindestens 16 Zeichen, wird nie angezeigt).

**Variante B – klassischer CLI-Cronjob** (nur wo der Hoster Kommandos erlaubt;
die `bin/`-Skripte nutzen dieselbe Logik wie der Web-Endpunkt). Im Cron-Panel
des Hosters die zum Vhost passende PHP-Binary eintragen — meist `php8.3` oder
ein Pfad wie `/opt/hosting/php83/bin/php`:

```cron
*/15 * * * * /opt/hosting/php83/bin/php /var/www/spamfilter/bin/cron.php >> /var/www/spamfilter/storage/logs/cron-stdout.log 2>&1
```

Die übrigen `bin/`-Skripte (`update-lists`, `update-rules`, `daily-report`,
`maintenance`) bleiben nutzbar, wenn du einzelne Aufgaben getrennt steuern
oder von Hand starten willst.

**Die CLI-PHP-Version ist auf Shared Hosting nicht automatisch die
Vhost-Version.** `bin/cron.php` prüft das beim Start und bricht mit einer
klaren Meldung ab, wenn `ext-imap` oder `ext-intl` in der falschen Version
fehlen. Das Dashboard warnt zusätzlich, wenn der letzte Lauf älter als
30 Minuten ist.

Beide Varianten schreiben einen Heartbeat je Job (`storage/heartbeat-<job>.json`)
plus den Haupt-Heartbeat (`storage/heartbeat.json`) für Dashboard und
Selbsttest; Audit-Einträge: `cron.web` (URL-Aufruf), `cron.admin` (Knopf in der
Oberfläche), `cron.token.regenerate` (Schlüsselwechsel).

---

## 10. Erste Schritte in der Oberfläche

1. Als `admin` anmelden (`/login.php`) und den zweiten Faktor einrichten (Pflicht).
   Unter **Einstellungen** Basis-URL, Versand (SMTP) und die eigene Adresse
   eintragen und bestätigen, unter **Benutzer** Personen einladen.
2. Als Benutzer anmelden, unter **Sicherheit** die E-Mail-Adresse bestätigen, dann
   **Postfächer → neues Postfach**: Name, IMAP-Server, Port, Benutzer,
   Passwort, Ordner für Posteingang und Spam. Danach **„IMAP testen“** —
   die Ausgabe listet alle Ordner des Servers; daraus lässt sich der
   richtige Spam-Ordner ablesen (z. B. `INBOX.Spam`, `Spam` oder `Junk`).
3. Optional SMTP-Daten ergänzen (für den Tagesreport).
4. **Status → Selbsttest ausführen**: prüft Verschlüsselung, TOTP,
   Datenbank, Speicher, Listen und die IMAP-Verbindung je Postfach.
5. **Training**: im Testpostfach 25 Spam- und 25 Ham-Mails als solche
   markieren. Der Bayes-Filter bewertet erst mit, wenn
   mindestens 30 Mails gelernt sind, davon je 10 Spam und 10 Ham.
6. **Einstellungen**: Basis-URL für die Freigabe-Links prüfen, Keyword-Liste
   anpassen, Quellen aktivieren.
7. Wiederherstellungscodes der zweiten Faktoren ausdrucken oder als Textdatei
   herunterladen und sicher aufbewahren.
8. Optional **Einstellungen → Notfall-Link zusätzlich in diesem Postfach
   ablegen**: hilft, wenn die Notfall-Mail nicht ankommt. Achtung: Wer das
   Postfach lesen kann und das Passwort kennt, kommt ohne zweiten Faktor hinein.
9. Unter **Protokoll** zeigt die **Auswertung** Treffer und Korrekturen;
   **Warum?** an einem Eintrag nennt die Punkte jedes Prüfschritts.

---

## Mehrbenutzer-Betrieb

- **Admin:** globale Vorgaben, Benutzer, Status. Keine eigenen Postfächer und keine
  Mails anderer in der Oberfläche. Für die eigene Post ein zweites Konto anlegen.
- **Benutzer:** bis zu 5 Postfächer (änderbar), eigene Regeln und abweichende
  Einstellungen, eigenes Protokoll und Training.
- **Status:** Jeder Benutzer sieht unter **Status**, ob der Filter läuft, was
  seine Postfächer prüft und wie aktuell Listen und Regeln sind.
- **Anmeldung:** mit Benutzername oder bestätigter E-Mail-Adresse.
- **Warnungen:** Bei wiederholten Fehlversuchen werden Benutzer und Admin per Mail
  gewarnt. Die Meldung bei Anmeldung von einem neuen Gerät lässt sich unter
  **Sicherheit** abschalten.
- **Zugang verloren:** Passwort neu per Mail-Link plus Code aus der App, zweiter
  Faktor per Mail-Link plus Passwort. Ist beides verloren, hilft der Admin.
- **Cronjob:** Das am längsten wartende Postfach kommt zuerst; je Lauf gilt ein
  Zeitbudget (Einstellungen → Zeitplan).

**Grenzen, die jeder Benutzer kennen sollte**

- Wer Zugriff auf Server, Datenbank und `config/local.php` hat, kann alle
  Postfächer lesen, weil die Anwendung die IMAP-Passwörter entschlüsseln muss.
- Der Admin kann für ein Konto einen neuen Zugangslink anzeigen lassen und sich
  damit als dieser Benutzer anmelden. Der Benutzer wird per Mail benachrichtigt,
  sofern seine Adresse bestätigt ist.
- Das Systemprotokoll (nur Admin) enthält Adressen und Betreffzeilen.
- Mit Passkey lässt sich auf der Anmeldeseite erkennen, ob es einen Benutzernamen
  gibt.

## 11. Betriebsempfehlungen

| Thema | Empfehlung |
|---|---|
| Schwellwert | mit **0,80** starten, nach 2–4 Wochen auf 0,90 anheben |
| Whitelist | Geschäftspartner, Newsletter und Systeme ausdrücklich eintragen |
| Spam-Aufbewahrung | `spam_retention_days` (Standard 30) verhindert, dass das Postfach voll läuft |
| Quarantäne | `spam_mode = quarantine` ist die sicherste Variante gegen Falsch-Positive |
| Lernmodus | `spam_mode = mark` verschiebt nichts, sondern setzt nur den Betreff-Präfix (Standard `[SPAM] `). Für die erste Zeit gut zum Beobachten; mit `learning_until` befristen, danach schaltet das Postfach automatisch zurück |
| Kontrolllisten | `dns_log` und `storage/logs/` regelmäßig ansehen |

---

## 12. Fehlersuche

| Symptom | Ursache und Abhilfe |
|---|---|
| „Cronjob läuft nicht" im Dashboard | Cronjob nicht eingetragen. Web-Cron: Adresse inkl. `&token=…` aus den Einstellungen prüfen (403 = falscher Schlüssel, 429 = Rate-Limit, 15 Minuten warten); testweise **Status → Cronjobs → „Jetzt ausführen“**. CLI: `php bin/selftest.php` zeigt die Umgebung der CLI. |
| Admin-Passwort vergessen | `php bin/init-admin.php` neu ausführen. |
| Zweiter Faktor verloren, keine Mail möglich | `php bin/reset-2fa.php <Benutzername>`. |
| Benutzer kommt nicht mehr hinein | **Benutzer → Per E-Mail senden** bzw. **Link anzeigen**. |
| „IMAP-Verbindung fehlgeschlagen" | Port/Verschlüsselung prüfen (993/SSL). Bei GMX: IMAP muss in den Kontoeinstellungen aktiviert sein. |
| „ext-imap fehlt" | PHP 8.4/8.5 gewählt — der reine PHP-Treiber übernimmt, es ist nichts zu installieren. |
| Bayes liefert 0,00 | Noch nicht genug Trainingsdaten (mindestens 30 Mails, davon je 10 Spam und 10 Ham). Statusseite zeigt den Trainingsstand. |
| Kein Tagesreport | SMTP-Daten prüfen (Testknopf im Postfach). `status.php` prüft zusätzlich, ob der Versand funktioniert. |
| Notfall-Mail kommt nicht | Manche Host-Mailserver nehmen nur Mails an eigene Domains an. Alternative: Notfallcode in ein eigenes Postfach legen. |
