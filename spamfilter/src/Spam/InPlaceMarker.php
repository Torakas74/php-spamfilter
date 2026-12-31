<?php

declare(strict_types=1);

namespace App\Spam;

use App\Imap\ImapService;
use App\Support\Logger;

/**
 * Marks or unmarks a message in the folder where it lies.
 *
 * IMAP cannot change headers – so the message is appended again with a changed
 * subject (APPEND) and the original is only deleted afterwards. Message-ID,
 * receipt date and read status are preserved.
 *
 * Used in learning mode ("only mark in the subject") by both the automatic run
 * (MailboxRunner) and the buttons of the interface (MessageActions) – so the
 * same logic applies to both ways.
 */
final class InPlaceMarker
{
    /**
     * Puts the prefix in front of the subject.
     *
     * @return array{ok:bool,uid:int,message:string}
     */
    public static function mark(ImapService $service, string $folder, int $uid, string $prefix, float $score = 0.0): array
    {
        if (trim($prefix) === '') {
            return ['ok' => false, 'uid' => $uid, 'message' => \App\Support\Lang::t('x.no_subject_prefix_is_configured', 'No subject prefix is configured.')];
        }

        return self::rewrite($service, $folder, $uid, $prefix, $score, true);
    }

    /**
     * Removes the prefix again.
     *
     * @return array{ok:bool,uid:int,message:string}
     */
    public static function unmark(ImapService $service, string $folder, int $uid, string $prefix): array
    {
        if (trim($prefix) === '') {
            return ['ok' => true, 'uid' => $uid, 'message' => \App\Support\Lang::t('x.no_subject_prefix_is_configured_nothing_to_r', 'No subject prefix is configured – nothing to remove.')];
        }

        return self::rewrite($service, $folder, $uid, $prefix, 0.0, false);
    }

    /**
     * @return array{ok:bool,uid:int,message:string}
     */
    private static function rewrite(
        ImapService $service,
        string $folder,
        int $uid,
        string $prefix,
        float $score,
        bool $add
    ): array {
        try {
            $raw = $service->fetchRaw($uid);
            $rawMessage = (string) ($raw['raw'] ?? '');

            if ($rawMessage === '') {
                Logger::warning('log.mark_skip_empty', ['uid' => $uid, 'folder' => $folder]);

                return ['ok' => false, 'uid' => $uid, 'message' => \App\Support\Lang::t('x.the_message_could_not_be_read', 'The message could not be read.')];
            }

            if (strlen($rawMessage) > SubjectMarker::MAX_REWRITE_BYTES) {
                Logger::warning('log.mark_skip_size', [
                    'uid'   => $uid,
                    'bytes' => strlen($rawMessage),
                ]);

                return ['ok' => false, 'uid' => $uid, 'message' => \App\Support\Lang::t('x.the_message_is_too_large_to_rename', 'The message is too large to rename.')];
            }

            $alreadyMarked = SubjectMarker::isMarked($rawMessage, $prefix);
            if ($add && $alreadyMarked) {
                return ['ok' => true, 'uid' => $uid, 'message' => \App\Support\Lang::t('x.the_message_already_carries_the_prefix', 'The message already carries the prefix.')];
            }
            if (!$add && !$alreadyMarked) {
                return ['ok' => true, 'uid' => $uid, 'message' => \App\Support\Lang::t('x.the_message_carries_no_prefix', 'The message carries no prefix.')];
            }

            $rewritten = $add
                ? SubjectMarker::mark($rawMessage, $prefix, $score)
                : SubjectMarker::unmark($rawMessage, $prefix);

            Logger::debug('log.mark_rewritten', [
                'uid' => $uid,
                'add' => $add,
                'old_len' => strlen($rawMessage),
                'new_len' => strlen($rewritten),
            ]);

            $flags = $service->fetchFlags($uid);
            if (!in_array('\Seen', $flags, true) && ($raw['seen'] ?? false)) {
                $flags[] = '\Seen';
            }

            if (!$service->append($folder, $rewritten, $flags, $raw['internaldate'] ?? null)) {
                Logger::warning('log.mark_append_failed', ['uid' => $uid, 'folder' => $folder]);

                return ['ok' => false, 'uid' => $uid, 'message' => \App\Support\Lang::t('x.the_message_could_not_be_appended_again', 'The message could not be appended again.')];
            }

            // Only remove the original once appending has worked.
            $service->delete([$uid]);

            $newUid = $service->findUidByMessageId((string) ($raw['message_id'] ?? ''));

            return [
                'ok'      => true,
                'uid'     => $newUid ?? $uid,
                'message' => $add ? \App\Support\Lang::t('x.the_prefix_was_added_to_the_subject', 'The prefix was added to the subject.') : \App\Support\Lang::t('x.the_prefix_was_removed_from_the_subject', 'The prefix was removed from the subject.'),
            ];
        } catch (\Throwable $e) {
            Logger::warning('log.mark_failed', ['error' => $e->getMessage(), 'uid' => $uid, 'folder' => $folder]);

            return ['ok' => false, 'uid' => $uid, 'message' => $e->getMessage()];
        }
    }
}
