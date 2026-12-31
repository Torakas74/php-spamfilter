<?php

declare(strict_types=1);

namespace App\Spam;

use App\Config\Database;
use App\Support\Logger;

/**
 * Own Naive Bayes implementation on the table `bayes_tokens`.
 *
 * Advantages: no third-party dependency, no ext-intl requirement, full control
 * over the schema and able to learn immediately.
 */
final class CustomBackend implements BayesBackend
{
    private const MAX_VOCABULARY = 200000;

    public function __construct(private readonly int $mailboxId)
    {
    }

    public function name(): string
    {
        return 'custom';
    }

    public function isAvailable(): bool
    {
        return true;
    }

    public function status(): array
    {
        $row = Database::fetchOne(
            'SELECT `trained_spam`, `trained_ham` FROM `mailboxes` WHERE `id` = ?',
            [$this->mailboxId]
        );

        return [
            'available'    => true,
            'trained_spam' => (int) ($row['trained_spam'] ?? 0),
            'trained_ham'  => (int) ($row['trained_ham'] ?? 0),
            'reason'       => \App\Support\Lang::t('x.custom_bayes_status', 'own implementation on bayes_tokens'),
        ];
    }

    public function classify(string $text): array
    {
        $tokens = self::tokenize($text);
        if ($tokens === []) {
            return ['probability' => 0.0, 'trained' => false, 'reason' => \App\Support\Lang::t('x.no_usable_tokens', 'no usable tokens')];
        }

        $status = $this->status();
        $trained = BayesReadiness::isReady((int) $status['trained_spam'], (int) $status['trained_ham']);
        if (!$trained) {
            return ['probability' => 0.0, 'trained' => false, 'reason' => \App\Support\Lang::t('x.model_not_trained_yet', 'Model not trained yet')];
        }

        $totals = Database::fetchOne(
            'SELECT COALESCE(SUM(`spam_count`), 0) AS `spam_total`, COALESCE(SUM(`ham_count`), 0) AS `ham_total`, COUNT(*) AS `vocab` '
            . 'FROM `bayes_tokens` WHERE `mailbox_id` = ?',
            [$this->mailboxId]
        );
        $spamTotal = (int) ($totals['spam_total'] ?? 0);
        $hamTotal = (int) ($totals['ham_total'] ?? 0);
        $vocab = (int) ($totals['vocab'] ?? 0);
        if ($spamTotal <= 0 && $hamTotal <= 0) {
            return ['probability' => 0.0, 'trained' => false, 'reason' => \App\Support\Lang::t('x.no_tokens_learned_yet', 'no tokens learned yet')];
        }

        $unique = array_values(array_unique($tokens));
        $placeholders = implode(',', array_fill(0, count($unique), '?'));
        $rows = Database::fetchAll(
            'SELECT `token`, `spam_count`, `ham_count` FROM `bayes_tokens` WHERE `mailbox_id` = ? AND `token` IN (' . $placeholders . ')',
            array_merge([$this->mailboxId], $unique)
        );

        $counts = [];
        foreach ($rows as $row) {
            $counts[(string) $row['token']] = [(int) $row['spam_count'], (int) $row['ham_count']];
        }

        $probability = self::probabilityFromCounts(
            $tokens,
            $counts,
            $spamTotal,
            $hamTotal,
            $vocab,
            (int) $status['trained_spam'],
            (int) $status['trained_ham']
        );

        return [
            'probability' => $probability,
            'trained'     => true,
            'reason'      => \App\Support\Lang::t('x.custom_bayes', 'own Bayes (custom)'),
        ];
    }

    /**
     * Laplace-smoothed multinomial Naive Bayes probability.
     *
     * Each token contributes the log-likelihood difference
     *   log((spam_token + 1) / (spam_total + vocab))
     * - log((ham_token + 1) / (ham_total + vocab)).
     * The values are averaged over the tokens, so that a long message does not get
     * more evidence by its length alone; the class prior comes from the number of
     * training mails. The sum is mapped to [0,1] by a sigmoid.
     *
     * @param array<int,string>                  $tokens  tokens with repetitions
     * @param array<string,array{0:int,1:int}>   $counts  token => [spam_count, ham_count]
     */
    public static function probabilityFromCounts(
        array $tokens,
        array $counts,
        int $spamTotal,
        int $hamTotal,
        int $vocab,
        int $spamDocs,
        int $hamDocs
    ): float {
        if ($tokens === []) {
            return 0.0;
        }

        $vocab = max(1, $vocab);
        $spamDenom = max(1, $spamTotal) + $vocab;
        $hamDenom = max(1, $hamTotal) + $vocab;

        // Class prior: ratio of the training mails (with Laplace smoothing).
        $score = log(($spamDocs + 1.0) / ($hamDocs + 1.0));

        $sum = 0.0;
        foreach ($tokens as $token) {
            [$spam, $ham] = $counts[$token] ?? [0, 0];
            $sum += log(($spam + 1.0) / $spamDenom) - log(($ham + 1.0) / $hamDenom);
        }

        $score += 4.0 * ($sum / count($tokens));

        return 1.0 / (1.0 + exp(-$score));
    }

    public function learn(string $text, bool $spam): bool
    {
        $tokens = self::tokenize($text);
        if ($tokens === []) {
            Logger::debug('log.custom_no_tokens', ['mailbox' => $this->mailboxId]);
            return false;
        }

        $column = $spam ? 'spam_count' : 'ham_count';
        $sql = 'INSERT INTO `bayes_tokens` (`mailbox_id`, `token`, `' . $column . '`) VALUES (?, ?, ?) '
            . Database::onConflict(['mailbox_id', 'token']) . '`' . $column . '` = `' . $column . '` + ?';

        foreach (array_count_values($tokens) as $token => $count) {
            $count = max(1, (int) $count);
            Database::execute($sql, [$this->mailboxId, (string) $token, $count, $count]);
        }

        Database::execute(
            'UPDATE `mailboxes` SET `trained_' . ($spam ? 'spam' : 'ham') . '` = `trained_' . ($spam ? 'spam' : 'ham') . '` + 1 WHERE `id` = ?',
            [$this->mailboxId]
        );

        Logger::debug('log.custom_learned', ['mailbox' => $this->mailboxId, 'tokens' => count($tokens)]);
        return true;
    }

    public function unlearn(string $text, bool $spam): bool
    {
        $tokens = self::tokenize($text);
        if ($tokens === []) {
            return false;
        }

        $column = $spam ? 'spam_count' : 'ham_count';
        foreach (array_count_values($tokens) as $token => $count) {
            $count = max(1, (int) $count);
            Database::execute(
                'UPDATE `bayes_tokens` SET `' . $column . '` = GREATEST(0, `' . $column . '` - ?) '
                . 'WHERE `mailbox_id` = ? AND `token` = ?',
                [$count, $this->mailboxId, (string) $token]
            );
        }

        Database::execute(
            'UPDATE `mailboxes` SET `trained_' . ($spam ? 'spam' : 'ham') . '` = GREATEST(0, `trained_' . ($spam ? 'spam' : 'ham') . '` - 1) WHERE `id` = ?',
            [$this->mailboxId]
        );

        return true;
    }

    public function rotate(): bool
    {
        // What was learned is kept. Only when the vocabulary gets very large are words
        // dropped that have occurred just once so far.
        $size = (int) Database::fetchValue('SELECT COUNT(*) FROM `bayes_tokens` WHERE `mailbox_id` = ?', [$this->mailboxId]);
        if ($size > self::MAX_VOCABULARY) {
            Database::execute(
                'DELETE FROM `bayes_tokens` WHERE `mailbox_id` = ? AND `spam_count` + `ham_count` <= 1',
                [$this->mailboxId]
            );
        }

        return true;
    }

    /**
     * Splits a text into tokens (words and numbers, at least 2 characters).
     *
     * @return array<int,string>
     */
    public static function tokenize(string $text): array
    {
        if (trim($text) === '') {
            return [];
        }

        $text = mb_strtolower($text, 'UTF-8');
        $parts = preg_split('/[^\p{L}\p{N}]+/u', $text, -1, PREG_SPLIT_NO_EMPTY);
        if (!is_array($parts)) {
            return [];
        }

        $tokens = [];
        foreach ($parts as $part) {
            $part = trim($part);
            if (mb_strlen($part) < 2) {
                continue;
            }
            $tokens[] = mb_substr($part, 0, 60);
            if (count($tokens) >= 400) {
                break;
            }
        }

        return $tokens;
    }
}
