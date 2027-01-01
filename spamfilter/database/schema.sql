-- ---------------------------------------------------------------------------
-- Spamfilter – MySQL schema (InnoDB, utf8mb4)
-- Import:  mysql -u <user> -p <database> < database/schema.sql
-- ---------------------------------------------------------------------------

SET NAMES utf8mb4;
SET time_zone = '+00:00';

-- 0) Users -------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `users` (
  `id`                      INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `username`                VARCHAR(60) NOT NULL,
  `email`                   VARCHAR(190) NOT NULL DEFAULT '',
  `email_verified_at`       DATETIME NULL,
  `role`                    ENUM('admin','user') NOT NULL DEFAULT 'user',
  `password_hash`           VARCHAR(255) NOT NULL DEFAULT '',  -- empty until the invitation is accepted
  `active`                  TINYINT(1) NOT NULL DEFAULT 1,
  `max_mailboxes`           SMALLINT UNSIGNED NOT NULL DEFAULT 5,
  `totp_enabled`            TINYINT(1) NOT NULL DEFAULT 0,
  `totp_secret_enc`         VARCHAR(255) NULL,
  `totp_pending_secret_enc` VARCHAR(255) NULL,
  `totp_pending_at`         BIGINT UNSIGNED NOT NULL DEFAULT 0,
  `totp_last_step`          BIGINT UNSIGNED NOT NULL DEFAULT 0,
  `totp_reset_required`     TINYINT(1) NOT NULL DEFAULT 0,
  `last_login_at`           DATETIME NULL,
  `created_at`              DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_users_name` (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Invitation and password links (single use, stored as hash only)
CREATE TABLE IF NOT EXISTS `user_tokens` (
  `id`         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id`    INT UNSIGNED NOT NULL,
  `token_hash` CHAR(64) NOT NULL,
  `expires_at` DATETIME NOT NULL,
  `used_at`    DATETIME NULL,
  `purpose`      VARCHAR(20) NOT NULL DEFAULT 'invite',   -- invite, password, factor
  `reset_factor` TINYINT(1) NOT NULL DEFAULT 0,
  `sent_to`      VARCHAR(190) NULL,                       -- address, if sent by mail
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_user_token` (`token_hash`),
  KEY `idx_user_token_user` (`user_id`),
  CONSTRAINT `fk_user_token_user` FOREIGN KEY (`user_id`)
    REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Per-user overrides of the global settings
CREATE TABLE IF NOT EXISTS `user_settings` (
  `user_id` INT UNSIGNED NOT NULL,
  `key`     VARCHAR(100) NOT NULL,
  `value`   TEXT,
  PRIMARY KEY (`user_id`, `key`),
  CONSTRAINT `fk_user_setting_user` FOREIGN KEY (`user_id`)
    REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 1) Mailboxes --------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `mailboxes` (
  `id`                  INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id`             INT UNSIGNED NOT NULL DEFAULT 0,  -- owner
  `name`                VARCHAR(100) NOT NULL,
  `imap_host`           VARCHAR(190) NOT NULL,
  `imap_port`           SMALLINT UNSIGNED NOT NULL DEFAULT 993,
  `imap_username`       VARCHAR(190) NOT NULL,
  `imap_password_enc`   VARCHAR(255) NOT NULL,          -- base64(nonce|cipher|tag)
  `imap_encryption`     ENUM('ssl','tls','none') NOT NULL DEFAULT 'ssl',
  `imap_validate_cert`  TINYINT(1) NOT NULL DEFAULT 1,
  `folder_separator`    VARCHAR(4) NOT NULL DEFAULT '.',
  `inbox_folder`        VARCHAR(190) NOT NULL DEFAULT 'INBOX',
  `spam_folder`         VARCHAR(190) NOT NULL DEFAULT 'INBOX.Spam',
  `threshold`           DECIMAL(4,3) NOT NULL DEFAULT 0.800,   -- P_final threshold
  `base_rate`           DECIMAL(4,3) NOT NULL DEFAULT 0.500,
  `spam_mode`           ENUM('spam','quarantine','mark','observe') NOT NULL DEFAULT 'spam',
  `spam_prefix`         VARCHAR(50) NOT NULL DEFAULT '[SPAM] ',
  `learning_until`      DATETIME NULL,               -- end of learning mode (NULL = unlimited)
  `quarantine_folder`   VARCHAR(190) NULL,
  `quarantine_days`     SMALLINT UNSIGNED NOT NULL DEFAULT 7,
  `spam_retention_days` SMALLINT UNSIGNED NOT NULL DEFAULT 30,  -- 0 = never delete automatically
  `bayes_backend`       ENUM('gecka','byjg','custom') NOT NULL DEFAULT 'gecka',
  `use_bayes`           TINYINT(1) NOT NULL DEFAULT 1,
  `use_heuristics`      TINYINT(1) NOT NULL DEFAULT 1,
  `use_blacklists`      TINYINT(1) NOT NULL DEFAULT 1,
  `use_dnsbl`           TINYINT(1) NOT NULL DEFAULT 1,
  `sa_enabled`          TINYINT DEFAULT NULL,           -- NULL = default
  `auto_learn_spam`     TINYINT(1) NOT NULL DEFAULT 0,
  `enabled`             TINYINT(1) NOT NULL DEFAULT 1,
  `last_uid`            BIGINT UNSIGNED NOT NULL DEFAULT 0,
  `uid_validity`        BIGINT UNSIGNED NULL,          -- UIDVALIDITY of last_uid
  `last_run_at`         DATETIME NULL,
  `last_run_status`     ENUM('never','ok','warn','error') NOT NULL DEFAULT 'never',
  `last_moved_count`    INT UNSIGNED NOT NULL DEFAULT 0,
  `last_run_ms`         INT UNSIGNED NULL,
  `last_error`          VARCHAR(500) NULL,
  `trained_spam`        INT UNSIGNED NOT NULL DEFAULT 0,
  `trained_ham`         INT UNSIGNED NOT NULL DEFAULT 0,
  `smtp_host`           VARCHAR(190) NULL,
  `smtp_port`           SMALLINT UNSIGNED NOT NULL DEFAULT 465,
  `smtp_username`       VARCHAR(190) NULL,
  `smtp_password_enc`   VARCHAR(255) NULL,
  `smtp_encryption`     ENUM('ssl','tls','none') NOT NULL DEFAULT 'ssl',
  `smtp_from_addr`      VARCHAR(190) NULL,
  `smtp_validate_cert`  TINYINT(1) NOT NULL DEFAULT 1,
  `report_enabled`      TINYINT(1) NOT NULL DEFAULT 1,
  `report_recipient`    VARCHAR(190) NULL,
  `report_hour`         TINYINT UNSIGNED NOT NULL DEFAULT 7,
  `last_report_at`      DATETIME NULL,
  `login_failed_at`     DATETIME NULL,               -- failed IMAP sign-in, pauses the rest of the day
  `login_error`         VARCHAR(500) NULL,
  `send_failed_at`      DATETIME NULL,               -- failed mail delivery, pauses the rest of the day
  `send_error`          VARCHAR(500) NULL,
  `created_at`          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at`          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_mailboxes_user_name` (`user_id`,`name`),
  KEY `idx_mailboxes_enabled` (`enabled`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2) Processing log --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `spam_log` (
  `id`         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `mailbox_id` INT UNSIGNED NOT NULL,
  `uid`        BIGINT UNSIGNED NOT NULL,
  `subject`    VARCHAR(120) NOT NULL DEFAULT '',
  `from_addr`  VARCHAR(190) NOT NULL DEFAULT '',
  `sent_at`    DATETIME NULL,
  `score`      DECIMAL(5,4) NOT NULL DEFAULT 0,
  `points`     INT NOT NULL DEFAULT 0,
  `detail`     TEXT NULL,
  `reason`     VARCHAR(300) NULL,
  `action`     VARCHAR(20) NOT NULL DEFAULT 'kept',  -- moved, kept, error, skipped, marked, deleted, trial, released, manual, observed
  `mail_key`   CHAR(40) NULL,                        -- folder-independent identifier (MailKey)
  `message`    VARCHAR(300) NULL,
  `source_type` VARCHAR(50) DEFAULT 'local',
  `api_result`  VARCHAR(50) DEFAULT 'none',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_spam_log_mailbox_created` (`mailbox_id`,`created_at`),
  KEY `idx_spam_log_uid` (`mailbox_id`,`uid`),
  KEY `idx_spam_log_key` (`mailbox_id`,`mail_key`),
  CONSTRAINT `fk_spam_log_mailbox` FOREIGN KEY (`mailbox_id`)
    REFERENCES `mailboxes` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3) Settings (incl. admin password hash) -----------------------------------
CREATE TABLE IF NOT EXISTS `settings` (
  `key`        VARCHAR(100) NOT NULL,
  `value`      TEXT NULL,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4) Audit-Log -------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `audit_log` (
  `id`         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `actor`      VARCHAR(100) NOT NULL DEFAULT 'admin',
  `action`     VARCHAR(60) NOT NULL,
  `entity`     VARCHAR(60) NOT NULL DEFAULT '',
  `entity_id`  VARCHAR(60) NOT NULL DEFAULT '',
  `details`    TEXT NULL,
  `ip`         VARCHAR(45) NOT NULL DEFAULT '',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_audit_created` (`created_at`),
  KEY `idx_audit_action` (`action`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5) Login rate limiting ---------------------------------------------------
CREATE TABLE IF NOT EXISTS `login_attempts` (
  `id`           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `action`       VARCHAR(40) NOT NULL DEFAULT 'login',
  `ip`           VARCHAR(45) NOT NULL,
  `attempted_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `success`      TINYINT(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (`id`),
  KEY `idx_login_attempts_ip_time` (`action`,`ip`,`attempted_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6) Address rules (whitelist/blacklist per mailbox) ------------------------
CREATE TABLE IF NOT EXISTS `rules` (
  `id`         INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `kind`       ENUM('whitelist','blacklist','keyword') NOT NULL,
  `pattern`    VARCHAR(255) NOT NULL,
  `field`      ENUM('from_email','from_domain','subject','body') NOT NULL DEFAULT 'from_email',
  `scope`      ENUM('global','user','mailbox') NOT NULL DEFAULT 'global',
  `mailbox_id` INT UNSIGNED NULL,
  `user_id`    INT UNSIGNED NULL,                 -- only for scope 'user'
  `points`     INT NOT NULL DEFAULT 0,
  `hard`       TINYINT(1) NOT NULL DEFAULT 0,
  `active`     TINYINT(1) NOT NULL DEFAULT 1,
  `action`     VARCHAR(20) DEFAULT 'move',        -- move, delete, trial
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_rules_lookup` (`kind`,`scope`,`mailbox_id`,`active`),
  CONSTRAINT `fk_rules_mailbox` FOREIGN KEY (`mailbox_id`)
    REFERENCES `mailboxes` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 7) 2FA: recovery codes (stored as hash only) --------------------
CREATE TABLE IF NOT EXISTS `totp_recovery_codes` (
  `id`         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id`    INT UNSIGNED NOT NULL DEFAULT 0,
  `code_hash`  CHAR(64) NOT NULL,
  `used_at`    DATETIME NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_totp_recovery_hash` (`code_hash`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 8) 2FA: emergency requests -------------------------------------------------
CREATE TABLE IF NOT EXISTS `emergency_requests` (
  `id`           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `token_hash`   CHAR(64) NOT NULL,
  `token_enc`    VARCHAR(255) NOT NULL,
  `status`       ENUM('pending','sent','used','expired') NOT NULL DEFAULT 'pending',
  `available_at` DATETIME NOT NULL,
  `expires_at`   DATETIME NOT NULL,
  `used_at`      DATETIME NULL,
  `ip`           VARCHAR(45) NOT NULL DEFAULT '',
  `created_at`   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_emergency_token` (`token_hash`),
  KEY `idx_emergency_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Passkeys ------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `webauthn_credentials` (
  `id`            INT NOT NULL AUTO_INCREMENT,
  `user_id`       INT UNSIGNED NOT NULL DEFAULT 0,
  `credential_id` VARCHAR(255) NOT NULL,
  `public_key`    TEXT NOT NULL,
  `counter`       INT UNSIGNED DEFAULT 0,
  `label`         VARCHAR(255) DEFAULT '',
  `user_handle`   VARCHAR(255) DEFAULT '',
  `record_json`   LONGTEXT NULL,
  `last_used_at`  DATETIME DEFAULT NULL,
  `created_at`    DATETIME DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 9) 2FA: trusted devices -------------------------------------------------
CREATE TABLE IF NOT EXISTS `trusted_devices` (
  `id`           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id`    INT UNSIGNED NOT NULL DEFAULT 0,
  `token_hash`   CHAR(64) NOT NULL,
  `label`        VARCHAR(100) NOT NULL DEFAULT '',
  `ip`           VARCHAR(45) NOT NULL DEFAULT '',
  `expires_at`   DATETIME NOT NULL,
  `last_used_at` DATETIME NULL,
  `created_at`   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_trusted_device_hash` (`token_hash`),
  KEY `idx_trusted_device_expires` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 10) Release links (single use, bound to one message) ----------------
CREATE TABLE IF NOT EXISTS `release_tokens` (
  `id`         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `mailbox_id` INT UNSIGNED NOT NULL,
  `uid`        BIGINT UNSIGNED NOT NULL,
  `log_id`     BIGINT UNSIGNED NULL,              -- entry in spam_log
  `token_hash` CHAR(64) NOT NULL,
  `expires_at` DATETIME NOT NULL,
  `used_at`    DATETIME NULL,
  `ip`         VARCHAR(45) NOT NULL DEFAULT '',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_release_token` (`token_hash`),
  KEY `idx_release_mailbox_uid` (`mailbox_id`,`uid`),
  CONSTRAINT `fk_release_mailbox` FOREIGN KEY (`mailbox_id`)
    REFERENCES `mailboxes` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 11) Training corrections (for the false-positive estimate) -------------
CREATE TABLE IF NOT EXISTS `training_log` (
  `id`         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `mailbox_id` INT UNSIGNED NOT NULL,
  `uid`        BIGINT UNSIGNED NOT NULL,
  `label`      ENUM('spam','ham') NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_training_mailbox_created` (`mailbox_id`,`created_at`),
  CONSTRAINT `fk_training_mailbox` FOREIGN KEY (`mailbox_id`)
    REFERENCES `mailboxes` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 12) Own Bayes counters (backend "custom") -------------------------------
CREATE TABLE IF NOT EXISTS `bayes_tokens` (
  `id`         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `mailbox_id` INT UNSIGNED NOT NULL,
  `token`      VARCHAR(190) NOT NULL,
  `spam_count` INT UNSIGNED NOT NULL DEFAULT 0,
  `ham_count`  INT UNSIGNED NOT NULL DEFAULT 0,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_bayes_mailbox_token` (`mailbox_id`,`token`),
  CONSTRAINT `fk_bayes_mailbox` FOREIGN KEY (`mailbox_id`)
    REFERENCES `mailboxes` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 15) What a message was learned as ---------------------------------
CREATE TABLE IF NOT EXISTS `learned_mails` (
  `mailbox_id` INT UNSIGNED NOT NULL,
  `mail_key`   CHAR(40) NOT NULL,
  `label`      ENUM('spam','ham') NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`mailbox_id`,`mail_key`),
  CONSTRAINT `fk_learned_mailbox` FOREIGN KEY (`mailbox_id`)
    REFERENCES `mailboxes` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 14) Later changes for existing installations -----------------
-- (already part of the CREATE TABLE statements on a new installation)

-- ALTER TABLE `mailboxes`
--   MODIFY `spam_mode` ENUM('spam','quarantine','mark') NOT NULL DEFAULT 'spam',
--   ADD COLUMN `spam_prefix` VARCHAR(50) NOT NULL DEFAULT '[SPAM] ' AFTER `spam_mode`,
--   ADD COLUMN `learning_until` DATETIME NULL AFTER `spam_prefix`;

-- ALTER TABLE `spam_log`
--   MODIFY `action` ENUM('moved','kept','error','skipped','marked') NOT NULL DEFAULT 'kept';

-- 13) Default settings -------------------------------------------------
INSERT IGNORE INTO `settings` (`key`, `value`) VALUES
  ('admin_password_hash', ''),
  ('admin.email', ''),
  ('admin.email_verified_at', ''),
  ('app.base_url', ''),
  ('totp.enabled', '0'),
  ('totp.last_used_step', '0'),
  ('use_dnsbl', '1'),
  ('use_rdap', '0'),
  ('whitelist_require_auth', '0'),
  ('report.skip_header', 'X-Spamfilter-Report'),
  ('points.dnsbl_ip', '3'),
  ('points.dnsbl_domain', '3'),
  ('points.new_domain', '4'),
  ('points.blacklist_max', '20'),
  ('points.single_source_max', '4'),
  ('max_mails_per_run', '500'),
  ('mail_max_bytes', '100000'),
  ('rdap.new_domain_days', '30'),
  ('heuristic.keywords', '[]'),
  ('heuristic.shorteners', '["bit.ly","tinyurl.com","t.co","goo.gl","is.gd","buff.ly","ow.ly","tiny.cc","rebrand.ly","shorturl.at"]'),
  ('heuristic.suspicious_mailers', '["mailer-daemon","sendmail","majordomo","mail delivery subsystem"]'),
  ('heuristic.phishing_categories', '{"Bank":["konto","bank","überweisung","credit","debit","girokonto"],"Zugang":["passwort","passwort zurücksetzen","login","anmeldung","verifizieren","bestätigen"],"Geschenk":["gewinnen","gutschein","kostenlos","gratis","rabatt"]}');
