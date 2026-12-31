<?php

declare(strict_types=1);

namespace App\Spam;

use App\Config\Database;
use App\Imap\NormalizedMessage;

/**
 * Remembers per message what it was learned as. So the same mail is not learned
 * twice, and a correction takes back what was learned.
 */
final class Training
{
    public static function learn(SpamProcessor $processor, int $mailboxId, NormalizedMessage $message, bool $spam): bool
    {
        $key = MailKey::of($message);
        $label = $spam ? 'spam' : 'ham';
        $known = Database::fetchValue('SELECT `label` FROM `learned_mails` WHERE `mailbox_id` = ? AND `mail_key` = ?', [$mailboxId, $key]);
        if ($known === $label) {
            return true;
        }
        if (is_string($known) && $known !== '') {
            $processor->unlearnForTraining($message, $known === 'spam');
            Database::execute('DELETE FROM `learned_mails` WHERE `mailbox_id` = ? AND `mail_key` = ?', [$mailboxId, $key]);
        }
        if (!$processor->learnForTraining($message, $spam)) {
            return false;
        }
        Database::execute(
            'INSERT INTO `learned_mails` (`mailbox_id`, `mail_key`, `label`) VALUES (?, ?, ?)',
            [$mailboxId, $key, $label]
        );

        return true;
    }
}
