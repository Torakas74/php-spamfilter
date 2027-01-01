<?php

declare(strict_types=1);

namespace App\Security;

use App\Config\Database;
use App\Config\Settings;
use App\Imap\ImapService;
use App\Support\Logger;
use App\Support\MailboxErrors;
use App\Support\OwnMail;

/**
 * Second way for the emergency link: it is placed via IMAP APPEND directly into
 * the inbox of one of the own mailboxes, without any mail being sent.
 */
final class EmergencyMailbox
{
    public const SETTING = 'emergency.mailbox_id';

    /** @return array<string,mixed>|null the chosen mailbox */
    public static function selected(): ?array
    {
        $id = Settings::getInt(self::SETTING, 0);

        return $id > 0 ? Database::fetchOne('SELECT * FROM `mailboxes` WHERE `id` = ?', [$id]) : null;
    }

    public static function deliver(string $subject, string $text): bool
    {
        $mailbox = self::selected();
        if ($mailbox === null || MailboxErrors::paused($mailbox, MailboxErrors::LOGIN)) {
            return false;
        }

        $service = null;
        try {
            $service = ImapService::forMailbox($mailbox);
            $messageId = OwnMail::newMessageId((string) $mailbox['imap_username']);
            $raw = implode("\r\n", [
                'From: Spamfilter <spamfilter@spamfilter.invalid>',
                'To: <' . preg_replace('/[\r\n<>]/', '', (string) $mailbox['imap_username']) . '>',
                'Subject: ' . mb_encode_mimeheader($subject, 'UTF-8', 'B', "\r\n"),
                'Date: ' . date('r'),
                'Message-ID: ' . $messageId,
                // Signed marker: the filter leaves the mail alone.
                OwnMail::headerName() . ': ' . OwnMail::sign($messageId),
                'MIME-Version: 1.0',
                'Content-Type: text/plain; charset=utf-8',
                'Content-Transfer-Encoding: 8bit',
                '',
                $text,
                '',
            ]);

            return $service->append((string) $mailbox['inbox_folder'], $raw);
        } catch (\Throwable $e) {
            Logger::warning('log.emergency_delivery_failed', ['error' => $e->getMessage()]);

            return false;
        } finally {
            $service?->close();
        }
    }
}
