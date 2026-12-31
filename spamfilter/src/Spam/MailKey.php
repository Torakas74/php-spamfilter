<?php

declare(strict_types=1);

namespace App\Spam;

use App\Imap\ImapService;
use App\Imap\MessageNormalizer;
use App\Imap\NormalizedMessage;

/**
 * Folder-independent identifier of a message.
 *
 * An IMAP UID is only valid in its folder: when moving or appending again the
 * server assigns a new one. The Message-ID is therefore used to find it again
 * (alternatively sender, date and subject without prefixes).
 */
final class MailKey
{
    public static function of(NormalizedMessage $message): string
    {
        $messageId = $message->headers['message-id'] ?? '';
        $messageId = trim((string) (is_array($messageId) ? reset($messageId) : $messageId));
        $subject = preg_replace('/^(\s*\[[^\]]*\]\s*)+/u', '', $message->subject) ?? $message->subject;
        $sender = strtolower($message->fromAddress);

        return sha1($messageId !== ''
            ? 'id|' . $messageId . '|' . $sender
            : 'alt|' . $sender . '|' . $message->date . '|' . trim($subject));
    }

    /**
     * Searches for the message in the given folders (newest first).
     * Leaves the folder where it was found selected.
     *
     * @param array<int,string> $folders
     * @return array{folder:string,uid:int,message:NormalizedMessage}|null
     */
    public static function find(ImapService $service, array $folders, string $key, int $maxPerFolder = 3000): ?array
    {
        foreach (array_unique(array_filter($folders, static fn (string $f): bool => trim($f) !== '')) as $folder) {
            if (!$service->folderExists($folder)) {
                continue;
            }
            $service->selectFolder($folder);
            $uids = $service->searchUids('ALL', 0);
            rsort($uids, SORT_NUMERIC);

            foreach (array_slice($uids, 0, $maxPerFolder) as $uid) {
                $message = MessageNormalizer::normalize($service->driver()->fetchHeader((int) $uid), []);
                if (self::of($message) === $key) {
                    return ['folder' => $folder, 'uid' => (int) $uid, 'message' => $message];
                }
            }
        }

        return null;
    }
}
