<?php

declare(strict_types=1);

namespace App\Support;

use App\Config\Config;
use App\Config\Database;

/**
 * Removes a mailbox including all data of this application. The mails on the
 * server remain untouched.
 */
final class MailboxRemover
{
    /** @return bool false if the mailbox is being processed right now */
    public static function delete(int $mailboxId): bool
    {
        $lockDir = Config::storage('locks');
        if (!is_dir($lockDir)) {
            @mkdir($lockDir, 0700, true);
        }
        $lock = @fopen($lockDir . '/mb_' . $mailboxId . '.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            return false;
        }

        try {
            // All other tables hang on the mailbox through ON DELETE CASCADE.
            Database::execute('DELETE FROM `mailboxes` WHERE `id` = ?', [$mailboxId]);
            // Older installations without foreign keys.
            foreach (['spam_log', 'training_log', 'learned_mails', 'bayes_tokens', 'release_tokens', 'rules'] as $table) {
                Database::execute('DELETE FROM `' . $table . '` WHERE `mailbox_id` = ?', [$mailboxId]);
            }
            // Own tables and files of the Bayes backends.
            foreach (Database::tables('sf_mb' . $mailboxId . '_') as $table) {
                if (preg_match('/^' . Database::prefix() . 'sf_mb' . $mailboxId . '_\w+$/D', $table) === 1) {
                    Database::execute('DROP TABLE `' . $table . '`');
                }
            }
            $dir = Config::storage('bayes/' . $mailboxId);
            foreach (glob($dir . '/*') ?: [] as $file) {
                if (is_file($file)) {
                    @unlink($file);
                }
            }
            @rmdir($dir);

            return true;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }
}
