<?php

declare(strict_types=1);

namespace App\Security;

use App\Config\Database;
use App\Spam\RuleRepository;
use App\Support\MailboxRemover;
use App\Support\Statistics;

/**
 * The only place through which pages get at mailboxes, rules and logs.
 * Everything is restricted to the signed-in user; foreign and unknown IDs behave
 * the same. Cron and command line work without this layer.
 *
 * The admin has no mailboxes: they manage the global rules and see only names
 * and numbers for all mailboxes, no mail contents.
 */
final class Access
{
    /** @return array<int,array<string,mixed>> the user's own mailboxes */
    public static function mailboxes(bool $enabledOnly = false): array
    {
        return Database::fetchAll(
            'SELECT * FROM `mailboxes` WHERE `user_id` = ?' . ($enabledOnly ? ' AND `enabled` = 1' : '') . ' ORDER BY `name` ASC',
            [self::userId()]
        );
    }

    /** @return array<string,mixed>|null */
    public static function mailbox(int $id): ?array
    {
        return Database::fetchOne('SELECT * FROM `mailboxes` WHERE `id` = ? AND `user_id` = ?', [$id, self::userId()]);
    }

    /** @return list<int> */
    private static function ownIds(): array
    {
        return array_map(static fn (array $m): int => (int) $m['id'], self::mailboxes());
    }

    public static function canAddMailbox(): bool
    {
        $user = Auth::user();

        return $user !== null && $user['role'] !== 'admin' && count(self::ownIds()) < (int) $user['max_mailboxes'];
    }

    public static function mailboxNameTaken(string $name, int $exceptId = 0): bool
    {
        foreach (self::mailboxes() as $mailbox) {
            if ((int) $mailbox['id'] !== $exceptId && mb_strtolower((string) $mailbox['name']) === mb_strtolower($name)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $columns column names come from the program, never from the request
     * @return int|null new ID; null if the limit is reached
     */
    public static function createMailbox(array $columns): ?int
    {
        if (!self::canAddMailbox()) {
            return null;
        }
        $columns['user_id'] = self::userId();

        return Database::insert(
            'INSERT INTO `mailboxes` (`' . implode('`, `', array_keys($columns)) . '`) VALUES ('
            . implode(', ', array_fill(0, count($columns), '?')) . ')',
            array_values($columns)
        );
    }

    /** @param array<string,mixed> $columns */
    public static function updateMailbox(int $id, array $columns): bool
    {
        unset($columns['user_id'], $columns['id']);
        if ($columns === [] || self::mailbox($id) === null) {
            return false;
        }
        $sets = implode(', ', array_map(static fn (string $c): string => "`$c` = ?", array_keys($columns)));
        Database::execute(
            'UPDATE `mailboxes` SET ' . $sets . ' WHERE `id` = ? AND `user_id` = ?',
            [...array_values($columns), $id, self::userId()]
        );

        return true;
    }

    /** @return bool false if the mailbox belongs to someone else or is being processed right now */
    public static function deleteMailbox(int $id): bool
    {
        return self::mailbox($id) !== null && MailboxRemover::delete($id);
    }

    // --- Rules ------------------------------------------------------------

    /** @return array<int,array<string,mixed>> rules the user may change */
    public static function rules(): array
    {
        return array_values(array_filter(RuleRepository::all(), self::mayEdit(...)));
    }

    /** @return array<string,mixed>|null */
    public static function rule(int $id): ?array
    {
        $rule = RuleRepository::find($id);

        return $rule !== null && self::mayEdit($rule) ? $rule : null;
    }

    /** @param array<string,mixed> $rule */
    private static function mayEdit(array $rule): bool
    {
        if (Auth::isAdmin()) {
            return $rule['scope'] === 'global';
        }

        return match ($rule['scope']) {
            'user'    => (int) $rule['user_id'] === self::userId(),
            'mailbox' => self::mailbox((int) $rule['mailbox_id']) !== null,
            default   => false,
        };
    }

    /**
     * All rules that apply to one of the user's mailboxes, with the flag 'editable'.
     *
     * @return array<int,array<string,mixed>>
     */
    public static function rulesFor(int $mailboxId): array
    {
        if (self::mailbox($mailboxId) === null) {
            return [];
        }

        return array_map(
            static fn (array $rule): array => $rule + ['editable' => self::mayEdit($rule)],
            RuleRepository::forMailbox($mailboxId)
        );
    }

    /**
     * Creates ($ruleId = 0) or changes. The scope depends on the role:
     * admin always global; user one own mailbox or all own ones.
     *
     * @param array<string,mixed> $data
     */
    public static function saveRule(int $ruleId, array $data): bool
    {
        if (self::userId() === 0 || ($ruleId > 0 && self::rule($ruleId) === null)) {
            return false;
        }

        $mailboxId = (int) ($data['mailbox_id'] ?? 0);
        $data['mailbox_id'] = null;
        $data['user_id'] = null;
        if (Auth::isAdmin()) {
            $data['scope'] = 'global';
        } elseif (($data['scope'] ?? '') === 'mailbox') {
            if (self::mailbox($mailboxId) === null) {
                return false;
            }
            $data['mailbox_id'] = $mailboxId;
        } else {
            $data['scope'] = 'user';
            $data['user_id'] = self::userId();
        }

        if ($ruleId > 0) {
            RuleRepository::update($ruleId, $data);
        } else {
            RuleRepository::create($data);
        }

        return true;
    }

    /** @return array<string,mixed>|null the deleted rule */
    public static function deleteRule(int $id): ?array
    {
        $rule = self::rule($id);
        if ($rule !== null) {
            RuleRepository::delete($id);
        }

        return $rule;
    }

    /** @return array{decision:string,matched:array<int,array<string,mixed>>}|null */
    public static function testAddress(string $address, int $mailboxId): ?array
    {
        return self::mailbox($mailboxId) === null ? null : RuleRepository::testAddress($address, $mailboxId);
    }

    // --- Log and figures --------------------------------------------------

    /** @return array<int,array<string,mixed>> entries of the user's own mailboxes */
    public static function logEntries(int $mailboxId, int $limit): array
    {
        $ids = self::ownIds();
        if ($mailboxId > 0) {
            $ids = array_values(array_intersect($ids, [$mailboxId]));
        }
        if ($ids === []) {
            return [];
        }

        return Database::fetchAll(
            'SELECT * FROM `spam_log` WHERE `mailbox_id` IN (' . implode(',', $ids) . ') ORDER BY `id` DESC LIMIT ' . max(1, $limit)
        );
    }

    public static function statistics(int $days, int $mailboxId = 0): array
    {
        return Statistics::collect($days, $mailboxId, self::ownIds());
    }

    /**
     * Figures of the overview: for a user about their mailboxes, for the admin as
     * the sum over all.
     *
     * @return array<string,int>
     */
    public static function dashboardStats(): array
    {
        $scope = '';
        if (!Auth::isAdmin()) {
            $scope = ' AND `mailbox_id` IN (' . implode(',', self::ownIds() ?: [0]) . ')';
        }
        $since7 = date('Y-m-d H:i:s', time() - 7 * 86400);
        $since30 = date('Y-m-d H:i:s', time() - 30 * 86400);
        $log = static fn (string $where, string $since): int => (int) Database::fetchValue(
            "SELECT COUNT(*) FROM `spam_log` WHERE $where AND `created_at` >= ?" . $scope,
            [$since]
        );

        return [
            'moved7'     => $log("`action` = 'moved'", $since7),
            'moved30'    => $log("`action` = 'moved'", $since30),
            'marked30'   => $log("`action` = 'marked'", $since30),
            'kept30'     => $log("`action` = 'kept'", $since30),
            'liveHits30' => $log("`api_result` = 'hit'", $since30),
            'errors'     => $log("`action` = 'error'", $since30),
            'fp'         => (int) Database::fetchValue("SELECT COUNT(*) FROM `training_log` WHERE `label` = 'ham' AND `created_at` >= ?" . $scope, [$since30]),
        ];
    }

    // --- Admin only -------------------------------------------------------

    /** All mailboxes for status and settings. @return array<int,array<string,mixed>> */
    public static function allMailboxes(): array
    {
        if (!Auth::isAdmin()) {
            return [];
        }

        return Database::fetchAll(
            'SELECT m.*, u.`username` AS `owner` FROM `mailboxes` m LEFT JOIN `users` u ON u.`id` = m.`user_id` ORDER BY m.`name` ASC'
        );
    }

    /** @return array{spam:int,ham:int,last:?string,detected:int} */
    public static function trainingSummary(int $mailboxId, string $since): array
    {
        if (!Auth::isAdmin() && self::mailbox($mailboxId) === null) {
            return ['spam' => 0, 'ham' => 0, 'last' => null, 'detected' => 0];
        }
        $count = static fn (string $label): int => (int) Database::fetchValue('SELECT COUNT(*) FROM `training_log` WHERE `mailbox_id` = ? AND `label` = ?', [$mailboxId, $label]);

        return [
            'spam'     => $count('spam'),
            'ham'      => $count('ham'),
            'last'     => Database::fetchValue('SELECT MAX(`created_at`) FROM `training_log` WHERE `mailbox_id` = ?', [$mailboxId]) ?: null,
            'detected' => (int) Database::fetchValue("SELECT COUNT(*) FROM `spam_log` WHERE `mailbox_id` = ? AND `action` IN ('marked', 'moved') AND `created_at` >= ?", [$mailboxId, $since]),
        ];
    }

    private static function userId(): int
    {
        return Auth::userId();
    }
}
