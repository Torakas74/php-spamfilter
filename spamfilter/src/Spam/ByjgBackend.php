<?php

declare(strict_types=1);

namespace App\Spam;

use App\Config\Config;
use App\Config\Database;
use App\Support\Logger;

/**
 * Bayes backend based on byjg/text-classifier.
 *
 * Binary Robinson-Fisher filter with token degeneration (successor of the b8
 * filter) – algorithmically very strong, but needs somewhat more training data
 * and PHP >= 8.3. The package is optional.
 */
final class ByjgBackend implements BayesBackend
{
    private ?object $classifier = null;

    public function __construct(private readonly int $mailboxId)
    {
    }

    public function name(): string
    {
        return 'byjg';
    }

    public function isAvailable(): bool
    {
        return class_exists(\ByJG\TextClassifier\BinaryClassifier::class)
            && class_exists(\ByJG\TextClassifier\Storage\Rdbms::class)
            && PHP_VERSION_ID >= 80300;
    }

    public function status(): array
    {
        $row = Database::fetchOne(
            'SELECT `trained_spam`, `trained_ham` FROM `mailboxes` WHERE `id` = ?',
            [$this->mailboxId]
        );

        $available = $this->isAvailable();
        $reason = $available
            ? \App\Support\Lang::t('x.robinson_fisher_with_token_degeneration', 'Robinson-Fisher with token degeneration')
            : \App\Support\Lang::t('x.not_available_package_missing_or_php_8_3', 'not available (package missing or PHP < 8.3)');

        return [
            'available'    => $available,
            'trained_spam' => (int) ($row['trained_spam'] ?? 0),
            'trained_ham'  => (int) ($row['trained_ham'] ?? 0),
            'reason'       => $reason,
        ];
    }

    public function classify(string $text): array
    {
        $classifier = $this->classifier();
        if ($classifier === null) {
            return ['probability' => 0.0, 'trained' => false, 'reason' => \App\Support\Lang::t('x.backend_not_available', 'Backend not available')];
        }

        try {
            $result = $classifier->classify($text);
            $choice = (string) ($result->choice ?? '');
            $score = (float) ($result->score ?? 0.0);
            $probability = strtolower($choice) === 'spam' ? $score : (1.0 - $score);

            $status = $this->status();
            $trained = BayesReadiness::isReady((int) $status['trained_spam'], (int) $status['trained_ham']);

            return [
                'probability' => $trained ? $probability : 0.0,
                'trained'     => $trained,
                'reason'      => 'byjg/text-classifier (Robinson-Fisher)',
            ];
        } catch (\Throwable $e) {
            Logger::warning('log.byjg_classify_failed', ['error' => $e->getMessage()]);

            return ['probability' => 0.0, 'trained' => false, 'reason' => \App\Support\Lang::t('x.classification_error', 'Classification error')];
        }
    }

    public function learn(string $text, bool $spam): bool
    {
        $classifier = $this->classifier();
        if ($classifier === null) {
            return false;
        }

        try {
            $classifier->learn($text, $spam
                ? \ByJG\TextClassifier\BinaryClassifier::SPAM
                : \ByJG\TextClassifier\BinaryClassifier::HAM);

            Database::execute(
                'UPDATE `mailboxes` SET `trained_' . ($spam ? 'spam' : 'ham') . '` = `trained_' . ($spam ? 'spam' : 'ham') . '` + 1 WHERE `id` = ?',
                [$this->mailboxId]
            );

            return true;
        } catch (\Throwable $e) {
            Logger::warning('log.byjg_learn_failed', ['error' => $e->getMessage()]);

            return false;
        }
    }

    public function unlearn(string $text, bool $spam): bool
    {
        $classifier = $this->classifier();
        if ($classifier === null) {
            return false;
        }

        try {
            $classifier->unlearn($text, $spam
                ? \ByJG\TextClassifier\BinaryClassifier::SPAM
                : \ByJG\TextClassifier\BinaryClassifier::HAM, null);

            Database::execute(
                'UPDATE `mailboxes` SET `trained_' . ($spam ? 'spam' : 'ham') . '` = GREATEST(0, `trained_' . ($spam ? 'spam' : 'ham') . '` - 1) WHERE `id` = ?',
                [$this->mailboxId]
            );

            return true;
        } catch (\Throwable $e) {
            Logger::warning('log.byjg_unlearn_failed', ['error' => $e->getMessage()]);

            return false;
        }
    }

    public function rotate(): bool
    {
        return true;
    }

    private function classifier(): ?object
    {
        if ($this->classifier !== null) {
            return $this->classifier;
        }
        if (!$this->isAvailable()) {
            return null;
        }

        try {
            $dir = Config::storage('bayes/' . $this->mailboxId);
            if (!is_dir($dir)) {
                @mkdir($dir, 0700, true);
            }
            $dbPath = $dir . '/byjg.sqlite';

            $storage = new \ByJG\TextClassifier\Storage\Rdbms(
                new \ByJG\Util\Uri('sqlite://' . $dbPath),
                new \ByJG\TextClassifier\Degenerator\StandardDegenerator(
                    new \ByJG\TextClassifier\Degenerator\ConfigDegenerator()
                )
            );
            $storage->createDatabase();

            $this->classifier = new \ByJG\TextClassifier\BinaryClassifier(
                new \ByJG\TextClassifier\ConfigBinaryClassifier(),
                $storage,
                new \ByJG\TextClassifier\Lexer\StandardLexer(
                    new \ByJG\TextClassifier\Lexer\ConfigLexer()
                )
            );

            return $this->classifier;
        } catch (\Throwable $e) {
            Logger::warning('log.byjg_init_failed', ['error' => $e->getMessage()]);

            return null;
        }
    }
}
