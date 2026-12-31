# PHP Spamfilter

[Deutsch](README.de.md)

A spam filter for IMAP mailboxes that runs on ordinary shared hosting – no root access, no SpamAssassin daemon and no `exec()`. It fetches messages via IMAP, scores them and then observes, marks or moves them.

## Features

- Multiple users with their own mailboxes and rules
- Bayesian filter that learns from spam and ham
- Custom rules, heuristics and selected SpamAssassin rules (reimplemented in PHP)
- Blocklists, DNSBL and URL checks
- Mode per mailbox: observe only, mark the subject, or move to a spam or quarantine folder
- Second factor (TOTP) or passkey sign-in
- User interface in English and German, light and dark

## Screenshots

All screenshots come from a demo with made-up data.

| Overview | Log with reasons |
|---|---|
| ![Overview](docs/screenshots/en/overview.png) | ![Log](docs/screenshots/en/log.png) |

| Rules | Status |
|---|---|
| ![Rules](docs/screenshots/en/rules.png) | ![Status](docs/screenshots/en/status.png) |

| Mailboxes | User administration |
|---|---|
| ![Mailboxes](docs/screenshots/en/mailboxes.png) | ![Users](docs/screenshots/en/admin-users.png) |

| Dark theme | Smartphone |
|---|---|
| ![Dark theme](docs/screenshots/en/overview-dark.png) | <img src="docs/screenshots/en/overview-mobile.png" alt="Smartphone" width="260"> |

## Requirements

- PHP 8.2 to 8.5 with `intl`, `json`, `mbstring`, `openssl` and `pdo`
- MariaDB/MySQL or SQLite
- Composer (recommended, see below)
- IMAP access to the mailboxes, HTTPS and a cron job

## Installation

**The easiest way:** download the ZIP file from [Releases](https://github.com/Torakas74/php-spamfilter/releases), unpack it, upload the `spamfilter/` folder via FTP and open `public/install.php` in your browser. All packages are included; you do not need Composer.

**From source:**

```bash
cd spamfilter
composer install --no-dev
```

**Without Composer:** the filter also runs without the additional packages. You then have no passkeys, no QR code during 2FA setup (you can type in the key instead) and no formatted message view, and mail is sent via PHP `mail()` instead of SMTP. Alternatively, run `composer install` on another computer and upload the `vendor/` folder as well.

Then open `public/install.php` in your browser and follow the instructions. Delete `public/install.php` after the installation.

- [Detailed guide](spamfilter/README.md)

## License

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). Parts are ported from Apache SpamAssassin.

© 2026 Torakas
