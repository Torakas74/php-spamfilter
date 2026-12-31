<?php

declare(strict_types=1);

namespace App\Spam;

use App\Config\Database;
use App\Imap\NormalizedMessage;

/**
 * Management of the address rules (whitelist/blacklist) per mailbox.
 *
 * Precedence by specificity:
 *   exact address 100 > address pattern 80 > exact domain 60 > domain pattern 40
 * On a tie the whitelist wins; with the same kind the mailbox rule comes before
 * the user's before the global one.
 */
final class RuleRepository
{
    /**
     * All active rules that apply to a mailbox: global ones, the owner's rules for
     * all of their mailboxes and those of the mailbox.
     *
     * @return array<int,array<string,mixed>>
     */
    public static function forMailbox(int $mailboxId): array
    {
        return Database::fetchAll(
            'SELECT * FROM `rules` WHERE `active` = 1 AND (`scope` = \'global\' OR (`scope` = \'mailbox\' AND `mailbox_id` = ?) '
            . 'OR (`scope` = \'user\' AND `user_id` = (SELECT `user_id` FROM `mailboxes` WHERE `id` = ?))) '
            . 'ORDER BY `kind` ASC, `id` ASC',
            [$mailboxId, $mailboxId]
        );
    }

    /** @return array<int,array<string,mixed>> */
    public static function all(): array
    {
        return Database::fetchAll('SELECT * FROM `rules` ORDER BY `scope` DESC, `id` DESC');
    }

    /** @return array<string,mixed>|null */
    public static function find(int $id): ?array
    {
        return Database::fetchOne('SELECT * FROM `rules` WHERE `id` = ?', [$id]);
    }

    public static function create(array $data): int
    {
        return Database::insert(
            'INSERT INTO `rules` (`kind`, `pattern`, `field`, `scope`, `mailbox_id`, `points`, `hard`, `active`, `action`, `user_id`) '
            . 'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                (string) $data['kind'],
                (string) $data['pattern'],
                (string) ($data['field'] ?? 'from_email'),
                (string) ($data['scope'] ?? 'mailbox'),
                isset($data['mailbox_id']) && $data['mailbox_id'] !== null ? (int) $data['mailbox_id'] : null,
                (int) ($data['points'] ?? 0),
                (int) ($data['hard'] ?? 0),
                (int) ($data['active'] ?? 1),
                (string) ($data['action'] ?? 'move'),
                isset($data['user_id']) ? (int) $data['user_id'] : null,
            ]
        );
    }

    public static function update(int $id, array $data): void
    {
        Database::execute(
            'UPDATE `rules` SET `kind` = ?, `pattern` = ?, `field` = ?, `scope` = ?, `mailbox_id` = ?, '
            . '`points` = ?, `hard` = ?, `active` = ?, `action` = ?, `user_id` = ? WHERE `id` = ?',
            [
                (string) ($data['kind'] ?? 'whitelist'),
                (string) ($data['pattern'] ?? ''),
                (string) ($data['field'] ?? 'from_email'),
                (string) ($data['scope'] ?? 'global'),
                isset($data['mailbox_id']) && $data['mailbox_id'] !== null ? (int) $data['mailbox_id'] : null,
                (int) ($data['points'] ?? 0),
                (int) ($data['hard'] ?? 0),
                (int) ($data['active'] ?? 1),
                (string) ($data['action'] ?? 'move'),
                isset($data['user_id']) ? (int) $data['user_id'] : null,
                $id,
            ]
        );
    }

    public static function delete(int $id): void
    {
        Database::execute('DELETE FROM `rules` WHERE `id` = ?', [$id]);
    }

    /**
     * Value the pattern is checked against.
     */
    private static function valuesFor(NormalizedMessage $message, string $field): array
    {
        return match ($field) {
            'from_email'  => [$message->fromAddress],
            'from_domain' => [$message->fromDomain],
            'subject'     => [$message->subject],
            'body'        => [$message->text],
            default       => [],
        };
    }

    /**
     * Evaluates all rules against a message.
     *
     * @return array{decision:string,matched:array<int,array<string,mixed>>,points:int,hard:bool,specificity:int,unproven:bool}
     */
    public static function evaluate(NormalizedMessage $message, int $mailboxId): array
    {
        $rules = self::forMailbox($mailboxId);

        $best = ['decision' => 'none', 'matched' => [], 'points' => 0, 'hard' => false, 'specificity' => 0, 'unproven' => false];
        $bestScore = -1;
        // Sender addresses can be forged: on request the whitelist only counts with proof
        // through SPF, DKIM or DMARC. Only checked once there is a match.
        $requireProof = \App\Config\Settings::getBool('whitelist_require_auth');
        $proven = null;
        $unproven = false;

        foreach ($rules as $rule) {
            $field = (string) ($rule['field'] ?? 'from_email');
            $values = self::valuesFor($message, $field);
            if ($values === []) {
                continue;
            }

            $anchored = in_array($field, ['from_email', 'from_domain'], true);
            $pattern = PatternMatcher::patternForField((string) $rule['pattern'], $field);
            $matched = false;
            foreach ($values as $value) {
                if ($value === '') {
                    continue;
                }
                if (PatternMatcher::matches($pattern, $value, $anchored)) {
                    \App\Support\Logger::debug('log.rules_hit', ['pattern' => $rule['pattern'], 'value' => $value]);
                    $matched = true;
                    break;
                }
            }
            if (!$matched) {
                continue;
            }

            // A match in subject or text weighs less than one on the sender.
            $specificity = $anchored
                ? PatternMatcher::specificity((string) $rule['pattern'])
                : PatternMatcher::SPECIFICITY_KEYWORD;
            $kind = (string) $rule['kind'];
            if ($kind === 'whitelist' && $requireProof) {
                $proven ??= SenderAuth::isProven($message, \App\Config\Settings::getString('sa.authserv_id', ''));
                if (!$proven) {
                    $unproven = true;
                    continue;
                }
            }
            $scope = (string) $rule['scope'];

            // Score: specificity dominates, whitelist beats blacklist on a tie,
            // mailbox-specific beats global.
            $score = $specificity * 1000;
            if ($kind === 'whitelist') {
                $score += 100;
            }
            $score += match ($scope) {
                'mailbox' => 10,
                'user'    => 5,
                default   => 0,
            };

            if ($score > $bestScore) {
                $bestScore = $score;
                $best = [
                    'decision'    => $kind === 'whitelist' ? 'whitelist' : 'blacklist',
                    'matched'     => [$rule],
                    'points'      => (int) ($rule['points'] ?? 0),
                    'hard'        => (bool) ((int) ($rule['hard'] ?? 0) === 1),
                    'specificity' => $specificity,
                    'unproven'    => false,
                ];
            }
        }
        $best['unproven'] = $unproven;

        return $best;
    }

    /**
     * Tests an address against the rules (for the test button in the interface).
     *
     * @return array{decision:string,matched:array<int,array<string,mixed>>}
     */
    public static function testAddress(string $address, int $mailboxId): array
    {
        $rules = self::forMailbox($mailboxId);
        $matched = [];
        $decision = 'none';

        foreach ($rules as $rule) {
            $field = (string) ($rule['field'] ?? 'from_email');
            if ($field !== 'from_email' && $field !== 'from_domain') {
                continue;
            }
            $value = $field === 'from_domain'
                ? strtolower(substr(strrchr($address, '@') ?: '', 1))
                : strtolower($address);

            if ($value === '' || !PatternMatcher::matches(PatternMatcher::patternForField((string) $rule['pattern'], $field), $value, true)) {
                continue;
            }
            $matched[] = $rule;
            $decision = (string) $rule['kind'] === 'whitelist' ? 'whitelist' : 'blacklist';
        }

        return ['decision' => $decision, 'matched' => $matched];
    }
}
