# PHP Spamfilter

[English](README.md)

Ein Spamfilter für IMAP-Postfächer, der auf gewöhnlichem Shared Hosting läuft – ohne Root-Zugriff, ohne SpamAssassin-Dienst und ohne `exec()`. Er holt die Mails per IMAP ab, bewertet sie und beobachtet, markiert oder verschiebt sie.

## Funktionen

- Mehrere Benutzer mit eigenen Postfächern und Regeln
- Bayes-Filter, der aus Spam und Ham lernt
- Eigene Regeln, Heuristiken und ausgewählte SpamAssassin-Regeln (in PHP umgesetzt)
- Blacklisten, DNSBL und URL-Prüfungen
- Betriebsarten je Postfach: nur beobachten, im Betreff markieren, in Spam- oder Quarantäne-Ordner verschieben
- Anmeldung mit zweitem Faktor (TOTP) oder Passkey
- Oberfläche auf Deutsch und Englisch, hell und dunkel

## Screenshots

Alle Aufnahmen stammen aus einer Demo mit erfundenen Daten.

| Übersicht | Protokoll mit Begründung |
|---|---|
| ![Übersicht](docs/screenshots/de/overview.png) | ![Protokoll](docs/screenshots/de/log.png) |

| Regeln | Status |
|---|---|
| ![Regeln](docs/screenshots/de/rules.png) | ![Status](docs/screenshots/de/status.png) |

| Postfächer | Benutzerverwaltung |
|---|---|
| ![Postfächer](docs/screenshots/de/mailboxes.png) | ![Benutzer](docs/screenshots/de/admin-users.png) |

| Dunkles Design | Smartphone |
|---|---|
| ![Dunkles Design](docs/screenshots/de/overview-dark.png) | <img src="docs/screenshots/de/overview-mobile.png" alt="Smartphone" width="260"> |

## Voraussetzungen

- PHP 8.2 bis 8.5 mit `intl`, `json`, `mbstring`, `openssl` und `pdo`
- MariaDB/MySQL oder SQLite
- Composer (empfohlen, siehe unten)
- IMAP-Zugang zu den Postfächern, HTTPS und ein Cronjob

## Installation

**Am einfachsten:** Unter [Releases](https://github.com/Torakas74/php-spamfilter/releases) das ZIP herunterladen, entpacken, den Ordner `spamfilter/` per FTP hochladen und `public/install.php` im Browser aufrufen. Alle Pakete sind enthalten, Composer ist nicht nötig.

**Aus dem Quellcode:**

```bash
cd spamfilter
composer install --no-dev
```

**Ohne Composer:** Der Filter läuft auch ohne die zusätzlichen Pakete. Es fehlen dann Passkeys, der QR-Code bei der 2FA-Einrichtung (der Schlüssel lässt sich von Hand eingeben) und die formatierte Mail-Ansicht; Mails werden dann über PHP `mail()` statt über SMTP versendet. Alternativ kann `composer install` auf einem anderen Rechner laufen; danach wird der Ordner `vendor/` mit hochgeladen.

Danach `public/install.php` im Browser aufrufen und den Anweisungen folgen. Nach der Installation die Datei `public/install.php` löschen.

- [Ausführliche Anleitung](spamfilter/README.de.md)

## Lizenz

Apache License 2.0, siehe [LICENSE](LICENSE) und [NOTICE](NOTICE). Teile sind aus Apache SpamAssassin portiert.

© 2026 Torakas
