# End-to-end tests

`sh tools/e2e/run.sh` (requires Docker). Starts MariaDB and Dovecot in their own
containers, runs all tests against MariaDB and SQLite, each with the native and the
pure PHP driver, and cleans up afterwards. Real mailboxes are not touched.

| File | Content |
|---|---|
| `install.php` | web installer, sign-in, concurrent writes |
| `mail.php` | moving, rules, learning mode, release, maintenance, emergency access |
| `own.php` | own (signed) and forged system mails, rules on subject and body |
| `fixes.php` | observation mode, whitelist proof, Bayes rotation, SMTP, report, unlearning, schedule, deleting |
| `sa.php` | SpamAssassin rules |
| `log.php` | debug log, all pages, schedule form, deleting |
| `users.php` | migration to multi-user, sign-in, invitation, separation of rights |
| `access.php` | users see only their own data, notifications, lockout, time budget |

`sa.php` and `log.php` run with the small test rule in `rules/`. Other rules:
`RULES=/path/to/cf-files sh tools/e2e/run.sh`.
