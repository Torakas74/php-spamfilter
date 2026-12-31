# Spam filter – installation and operation

[Deutsch](README.de.md)

> **Quick start with the web installer:** upload everything via FTP, open
> `https://your-domain.com/spamfilter/public/install.php` in your browser and enter
> the database access, base URL and admin password. Folders, `config/local.php`,
> the key, the tables and the admin hash are created automatically. Then delete
> `public/install.php` via FTP. Sections 2–8 describe the manual way.

Multiple users with their own mailboxes, spam detection with Bayes, heuristics,
blocklists and DNSBL. Runs on shared hosting with PHP 8.2–8.5, MySQL and IMAP –
without root access, without a SpamAssassin installation and without `exec()`.
Selected SpamAssassin rules are reimplemented in PHP.

---

## 1. Requirements

| Component | Requirement | Note |
|---|---|---|
| PHP | 8.2 or newer (**8.3** recommended) | from 8.4 on, `ext-imap` is only available via PECL – the pure PHP driver is used then |
| Extensions | `ext-intl`, `ext-mbstring`, `ext-openssl`, `ext-pdo`, `ext-json`; `ext-imap` optional (otherwise pure PHP driver) | without `ext-intl` the Bayes backend `gecka` is not available; `byjg`/`custom` is used instead |
| Composer | 2.x | recommended; without Composer see section 7 |
| Database | MariaDB 10.4+ / MySQL 5.7 or 8.x, alternatively SQLite | for SQLite see section 5 |
| IMAP | port 993 (SSL) at your mail provider | the credentials are entered per mailbox |
| Cron job | every 5 to 15 minutes | in your host's cron panel (command or URL, see section 9) |
| HTTPS | required | enforced via `.htaccess` |

---

## 2. Uploading files and directories

Upload the contents of the `spamfilter/` folder **completely into one directory**
on the server, including both `.htaccess` files. Everything stays together:

```
spamfilter/            installation directory
├── .htaccess          blocks everything except public/
├── public/            the only folder that should be reachable from the web
├── src/  bin/  database/  resources/  vendor/
├── config/            credentials and keys
└── storage/           lists, logs, temporary files
```

- **Safest:** point the domain or subdomain directly to `…/spamfilter/public`.
  Then `config/`, `storage/` and the source code cannot be reached from the web at all.
- **If that is not possible** and the domain points to the installation directory,
  the `.htaccess` there blocks everything except `public/` (Apache with `mod_rewrite`).
  Check this once: `https://your-domain.com/storage/` and `…/config/` must answer
  with "403 Forbidden".

**With the web installer you do not have to create anything else:** it creates
`config/` and the subfolders of `storage/` itself. The web server needs write
permission for this.

Only for a manual setup, run this in the installation directory:

```bash
mkdir -p config storage/lists storage/background storage/bayes storage/locks storage/logs storage/tmp
chmod 750 config storage storage/*
```

---

## 3. Configuration

Environment variables are rarely available on shared hosting. So create
`config/local.php` (it must not be reachable through the browser):

```php
<?php
return [
    'APP_ENCRYPTION_KEY' => '<output of step 4>',
    'DB_HOST'   => 'localhost',
    'DB_PORT'   => 3306,
    'DB_NAME'   => 'spamfilter',
    'DB_USER'   => 'spamfilter',
    'DB_PASS'   => 'secret',
    // 'DB_PREFIX' => 'sf_',   // optional, see below
    'APP_BASE_URL' => 'https://example.org/spamfilter',
    'APP_TIMEZONE' => 'Europe/Berlin',
];
```

Alternatively (preferred where possible) set them as real environment variables –
they take precedence over the file.

### Several installations in one database

With `DB_PREFIX` (letters, digits, `_`, at most 20 characters; MariaDB/MySQL only)
all tables of this installation are named e.g. `sf_mailboxes`. This lets several
installations share one database. On a new installation the installer generates a
prefix itself (e.g. `sf3a9c_`, editable in the form) and aborts if it is already
taken. The same mailbox must not be active in two installations at the same time.

For an existing installation the entry alone is not enough: the tables have to be
renamed at the same time (back up first, and stop the cron job and the web
interface meanwhile), for example
`RENAME TABLE mailboxes TO sf_mailboxes, settings TO sf_settings, …;`.

---

## 4. Generating the encryption key

```bash
php -r "echo base64_encode(random_bytes(32)), PHP_EOL;"
```

The value goes into `APP_ENCRYPTION_KEY`. Do **not** put it into Git, the web root
or the database. This key encrypts the IMAP/SMTP passwords and the TOTP secret.

---

## 5. Creating the MySQL database and user

```sql
CREATE DATABASE spamfilter CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'spamfilter'@'localhost' IDENTIFIED BY 'secret';
GRANT SELECT, INSERT, UPDATE, DELETE ON spamfilter.* TO 'spamfilter'@'localhost';
FLUSH PRIVILEGES;
```

No `DROP`, no `GRANT`, no `FILE` – the application needs none of these.

---

Mailboxes may only use publicly reachable mail servers on the usual ports.
If your mail server is in your own network, add
`'ALLOW_PRIVATE_MAIL_HOSTS' => true,` to `config/local.php`.

### Alternative: SQLite (without a database server)

Requires `ext-pdo_sqlite`. Choose "SQLite" in the installer, or enter this in
`config/local.php` instead of the `DB_*` credentials:

```php
'DB_DRIVER' => 'sqlite',
// optional:
// 'DB_PATH'    => '/absolute/path/spamfilter.sqlite',  // default: storage/db/
// 'DB_JOURNAL' => 'delete',                            // if storage/ is on a network drive
```

The file and tables are created on first access; section 6 does not apply.

- The file must **not be reachable through the browser** (point the domain to
  `public/`; the supplied `.htaccess` blocks the rest). It contains the password
  hash and encrypted credentials.
- Keep `database/schema.sql` on the server: later schema changes are applied from it.
- Backup: do not just copy the `.sqlite` file while the application is running.
  `sqlite3 spamfilter.sqlite ".backup backup.sqlite"` gives you a complete state.
- Switching between MariaDB and SQLite does **not transfer any data**.

---

## 6. Importing the schema

```bash
mysql -u spamfilter -p spamfilter < database/schema.sql
```

The schema creates all tables (mailboxes, log, settings, audit log, rules, 2FA
tables, release links) and sets the default values.

---

## 7. Installing packages

Ideally **before** uploading or before opening the installer:

```bash
composer install --no-dev
```

If Composer cannot run on the server, run the command on another computer and
upload the `vendor/` folder as well.

| Package (installed automatically) | Used for | without it |
|---|---|---|
| `web-auth/webauthn-lib` | passkeys | no passkeys; 2FA via app still works |
| `bacon/bacon-qr-code` | QR code for 2FA setup | type in the key manually |
| `ezyang/htmlpurifier` | formatted message view | source text only |
| `phpmailer/phpmailer` | sending via an SMTP server | sent via PHP `mail()`, SMTP settings have no effect |

Additionally possible with `composer require <package>`:

| Package (optional) | Used for | without it |
|---|---|---|
| `gecka/spamfilter` | Bayes with language background tables (needs little training) | built-in Bayes filter |
| `byjg/text-classifier` | Robinson-Fisher Bayes (PHP ≥ 8.3) | built-in Bayes filter |
| `ssilence/php-imap-client` | native IMAP driver (needs `ext-imap`) | pure PHP driver |

`php bin/setup.php` checks the environment and shows the matching commands.
For `gecka`, also create the language background tables:

```bash
vendor/bin/spamfilter-background --to=storage/background de en
```

---

## 8. Setting the admin password

```bash
php bin/init-admin.php
```

At least 12 characters, Argon2id. There is no default password. The user name is
`admin`; you can change it later under **Users**.

---

## 9. Setting up cron jobs

**Option A – web cron via URL (recommended wherever the host can only call a
URL):** after signing in, **Settings → "Cronjobs via the web (HTTP)"** shows the
cron key and, for each job, the complete address (`…/cron.php?job=…&token=…`) and
a `curl` command line with the `X-Cron-Key` header. **One cron job is enough:**
`cron` every 15 minutes. It also runs the other tasks once they are due according
to **Settings → Schedule** (at most one per call, plus the daily report). Without a
valid key `public/cron.php` answers with HTTP 403, after 10 failed attempts per IP
within 15 minutes with HTTP 429. **Status → Cronjobs** shows the last run of each
job (time, result, source: web cron/interface/CLI) and lets you test it with
"Run now". "Regenerate token" invalidates the old key immediately – you then have
to enter the new addresses in your hosting panel. Optionally, `config/local.php`
accepts an additional key of your own, `'APP_CRON_KEY' => '…'` (at least 16
characters, never displayed).

**Option B – classic CLI cron job** (only where the host allows commands; the
scripts in `bin/` use the same logic as the web endpoint). In the host's cron panel
enter the PHP binary that matches your web server – usually `php8.3` or a path
such as `/opt/hosting/php83/bin/php`:

```cron
*/15 * * * * /opt/hosting/php83/bin/php /var/www/spamfilter/bin/cron.php >> /var/www/spamfilter/storage/logs/cron-stdout.log 2>&1
```

The other `bin/` scripts (`update-lists`, `update-rules`, `daily-report`,
`maintenance`) can still be used if you want to control tasks separately or start
them by hand.

**On shared hosting the CLI PHP version is not automatically the web server
version.** `bin/cron.php` checks this on start and stops with a clear message if
`ext-imap` or `ext-intl` are missing in the wrong version. The dashboard also
warns you if the last run is older than 30 minutes.

Both options write one heartbeat per job (`storage/heartbeat-<job>.json`) plus the
main heartbeat (`storage/heartbeat.json`) for the dashboard and self-test; audit
entries: `cron.web` (URL call), `cron.admin` (button in the interface),
`cron.token.regenerate` (key change).

---

## 10. First steps in the interface

1. Sign in as `admin` (`/login.php`) and set up the second factor (mandatory).
   Under **Settings** enter and confirm the base URL, mail sending (SMTP) and your
   own address; under **Users** invite people.
2. Sign in as a user, confirm the email address under **Security**, then
   **Mailboxes → New mailbox**: name, IMAP server, port, user name, password,
   inbox and spam folder. Then click **"Test IMAP"** – the output lists all folders
   on the server, so you can find the right spam folder (e.g. `INBOX.Spam`,
   `Spam` or `Junk`).
3. Optionally add SMTP details (for the daily report).
4. **Status → Run self-test**: checks encryption, TOTP, database, storage, lists
   and the IMAP connection of each mailbox.
5. **Training**: in a test mailbox, mark 25 spam and 25 ham messages as such. The
   Bayes filter only takes part once at least 30 messages have been learned, with
   at least 10 spam and 10 ham among them.
6. **Settings**: check the base URL for release links, adjust the keyword list,
   enable sources.
7. Print the recovery codes of your second factor, or download them as a text
   file, and keep them safe.
8. Optionally **Settings → "Also place the emergency link into this mailbox"**:
   helps if the emergency email does not arrive. Note: anyone who can read that
   mailbox and knows the password gets in without the second factor.
9. Under **Log**, the **Evaluation** shows hits and corrections; **Why?** on an
   entry lists the points of each check.

---

## Multi-user operation

- **Admin:** global defaults, users, status. No mailboxes of their own and no
  access to other people's mail in the interface. Create a second account for your
  own mail.
- **Users:** up to 5 mailboxes (adjustable), their own rules and settings that
  differ from the defaults, their own log and training.
- **Status:** every user can see under **Status** whether the filter is running,
  what checks their mail and how up to date lists and rules are.
- **Sign-in:** with the user name or a confirmed email address.
- **Warnings:** after repeated failed attempts, the user and the admin are warned
  by email. The notification about a sign-in from a new device can be switched off
  under **Security**.
- **Lost access:** a new password via email link plus the code from the app, a new
  second factor via email link plus the password. If both are lost, the admin helps.
- **Cron job:** the mailbox that has waited longest comes first; each run has a
  time budget (Settings → Schedule).

**Limits every user should know**

- Anyone with access to the server, the database and `config/local.php` can read
  all mailboxes, because the application has to decrypt the IMAP passwords.
- The admin can display a new access link for an account and thereby sign in as
  that user. The user is notified by email if their address is confirmed.
- The system log (admin only) contains addresses and subject lines.
- With passkeys, the sign-in page reveals whether a user name exists.

## 11. Operating recommendations

| Topic | Recommendation |
|---|---|
| Threshold | start with **0.80**, raise to 0.90 after 2–4 weeks |
| Whitelist | explicitly add business partners, newsletters and systems |
| Spam retention | `spam_retention_days` (default 30) keeps the mailbox from filling up |
| Quarantine | `spam_mode = quarantine` is the safest option against false positives |
| Learning mode | `spam_mode = mark` moves nothing and only adds the subject prefix (default `[SPAM] `). Good for watching at the start; limit it with `learning_until`, after which the mailbox switches back automatically |
| Control lists | check `dns_log` and `storage/logs/` regularly |

---

## 12. Troubleshooting

| Symptom | Cause and remedy |
|---|---|
| Dashboard says the cron job is not running | No cron job set up. Web cron: check the address including `&token=…` from the settings (403 = wrong key, 429 = rate limit, wait 15 minutes); test with **Status → Cronjobs → "Run now"**. CLI: `php bin/selftest.php` shows the CLI environment. |
| Admin password forgotten | run `php bin/init-admin.php` again. |
| Second factor lost, no email possible | `php bin/reset-2fa.php <username>`. |
| A user cannot get in any more | **Users → "Send by email"** or **"Show link"**. |
| IMAP connection failed | check port and encryption (993/SSL). With some providers IMAP must first be enabled in the account settings. |
| `ext-imap` is missing | PHP 8.4/8.5 selected – the pure PHP driver takes over, nothing to install. |
| Bayes returns 0.00 | not enough training data yet (at least 30 messages, 10 spam and 10 ham among them). The status page shows the training level. |
| No daily report | check the SMTP settings (test button in the mailbox). `status.php` also checks whether sending works. |
| Emergency email does not arrive | some hosts' mail servers only accept mail to their own domains. Alternative: place the emergency code into one of your own mailboxes. |
