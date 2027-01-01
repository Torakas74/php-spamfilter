<?php

declare(strict_types=1);

namespace App\Support;

use App\Config\Database;

/**
 * Failed sign-ins (IMAP) and failed mail delivery (SMTP) of a mailbox.
 *
 * After a failure there is no further automatic attempt on the same day, so that
 * a provider does not block the server because of repeated attempts. A success,
 * e.g. through the connection test, or saving the mailbox lifts the pause.
 */
final class MailboxErrors
{
    public const LOGIN = 'login';
    public const SEND = 'send';

    /** @param array<string,mixed> $mailbox */
    public static function paused(array $mailbox, string $kind, ?int $now = null): bool
    {
        $failed = strtotime((string) ($mailbox[$kind . '_failed_at'] ?? ''));

        return $failed !== false && date('Y-m-d', $failed) === date('Y-m-d', $now ?? time());
    }

    public static function record(int $mailboxId, string $kind, string $error): void
    {
        self::write($mailboxId, $kind, date('Y-m-d H:i:s'), mb_substr($error, 0, 500));
    }

    public static function clear(int $mailboxId, string $kind): void
    {
        self::write($mailboxId, $kind, null, null);
    }

    /**
     * Texts for the interface, unescaped.
     *
     * @param array<string,mixed> $mailbox
     * @return array<int,string>
     */
    public static function notices(array $mailbox): array
    {
        $texts = [
            self::LOGIN => [
                Lang::t('mbx.login_failed', 'Sign-in to the mailbox failed on %s: %s'),
                Lang::t('mbx.login_paused', 'No further automatic sign-in today. A successful connection test or saving the mailbox lifts this.'),
            ],
            self::SEND => [
                Lang::t('mbx.send_failed', 'Sending mail failed on %s: %s'),
                Lang::t('mbx.send_paused', 'No further daily report today. A successful test mail or saving the mailbox lifts this.'),
            ],
        ];

        $notices = [];
        foreach ($texts as $kind => [$failed, $paused]) {
            $at = strtotime((string) ($mailbox[$kind . '_failed_at'] ?? ''));
            if ($at !== false) {
                $notices[] = sprintf($failed, date('d.m.Y H:i', $at), (string) ($mailbox[$kind . '_error'] ?? ''))
                    . (self::paused($mailbox, $kind) ? ' ' . $paused : '');
            }
        }

        return $notices;
    }

    private static function write(int $mailboxId, string $kind, ?string $at, ?string $error): void
    {
        // The column names are built from $kind, so only the two known values are accepted.
        if ($mailboxId <= 0 || !in_array($kind, [self::LOGIN, self::SEND], true)) {
            return;
        }
        Database::execute(
            "UPDATE `mailboxes` SET `{$kind}_failed_at` = ?, `{$kind}_error` = ? WHERE `id` = ?",
            [$at, $error, $mailboxId]
        );
    }
}
