<?php

declare(strict_types=1);

namespace App\Spam;

use App\Config\Config;
use App\Config\Database;
use App\Support\Logger;

/**
 * Bayes backend based on gecka/spamfilter.
 *
 * Advantage: language background tables – so considerably fewer training mails
 * are needed. The package is only used if it is installed and ext-intl is
 * present.
 */
final class GeckaBackend implements BayesBackend
{
    private ?object $filter = null;
    private ?object $storage = null;

    public function __construct(private readonly int $mailboxId)
    {
    }

    public function name(): string
    {
        return 'gecka';
    }

    public function isAvailable(): bool
    {
        return class_exists(\Gecka\SpamFilter\SpamFilter::class)
            && class_exists(\Gecka\SpamFilter\Storage\PdoStorage::class)
            && extension_loaded('intl');
    }

    public function status(): array
    {
        $row = Database::fetchOne(
            'SELECT `trained_spam`, `trained_ham` FROM `mailboxes` WHERE `id` = ?',
            [$this->mailboxId]
        );

        $available = $this->isAvailable();
        $reason = $available
            ? \App\Support\Lang::t('x.language_background_tables_active', 'Language background tables active')
            : \App\Support\Lang::t('x.not_available_package_or_ext_intl_missing', 'not available (package or ext-intl missing)');

        return [
            'available'    => $available,
            'trained_spam' => (int) ($row['trained_spam'] ?? 0),
            'trained_ham'  => (int) ($row['trained_ham'] ?? 0),
            'reason'       => $reason,
        ];
    }

    public function classify(string $text): array
    {
        $filter = $this->filter();
        if ($filter === null) {
            return ['probability' => 0.0, 'trained' => false, 'reason' => \App\Support\Lang::t('x.backend_not_available', 'Backend not available')];
        }

        try {
            $score = $filter->classify($text);
            $probability = (float) $score->probability();
            $status = $this->status();
            $trained = BayesReadiness::isReady((int) $status['trained_spam'], (int) $status['trained_ham']);

            return [
                'probability' => $trained ? $probability : 0.0,
                'trained'     => $trained,
                'reason'      => \App\Support\Lang::t('x.gecka_reason', 'gecka/spamfilter (log odds, background tables)'),
            ];
        } catch (\Throwable $e) {
            Logger::warning('log.gecka_classify_failed', ['error' => $e->getMessage()]);

            return ['probability' => 0.0, 'trained' => false, 'reason' => \App\Support\Lang::t('x.classification_error', 'Classification error')];
        }
    }

    public function learn(string $text, bool $spam): bool
    {
        $filter = $this->filter();
        if ($filter === null) {
            return false;
        }

        try {
            $label = $spam
                ? \Gecka\SpamFilter\Label::Spam
                : \Gecka\SpamFilter\Label::Ham;
            // To unlearn, the library needs the generation from back then.
            $this->inTransaction(function () use ($filter, $text, $label): void {
                $generation = $filter->learn($text, $label);
                Database::execute(
                    'INSERT INTO `' . $this->learnedTable() . '` (`text_hash`, `generation`) VALUES (?, ?)'
                    . Database::onConflict(['text_hash']) . '`generation` = ?',
                    [sha1($text), $generation, $generation]
                );
            });

            Database::execute(
                'UPDATE `mailboxes` SET `trained_' . ($spam ? 'spam' : 'ham') . '` = `trained_' . ($spam ? 'spam' : 'ham') . '` + 1 WHERE `id` = ?',
                [$this->mailboxId]
            );

            return true;
        } catch (\Throwable $e) {
            Logger::warning('log.gecka_learn_failed', ['error' => $e->getMessage()]);

            return false;
        }
    }

    public function unlearn(string $text, bool $spam): bool
    {
        $filter = $this->filter();
        if ($filter === null) {
            return false;
        }

        try {
            $label = $spam
                ? \Gecka\SpamFilter\Label::Spam
                : \Gecka\SpamFilter\Label::Ham;
            // Without an entry (learned before this version) the current generation applies.
            $done = $this->inTransaction(function () use ($filter, $text, $label): bool {
                $learnedIn = Database::fetchValue('SELECT `generation` FROM `' . $this->learnedTable() . '` WHERE `text_hash` = ?', [sha1($text)]);

                return $filter->unlearn($text, $label, $learnedIn === null ? $filter->generation() : (int) $learnedIn);
            });
            if (!$done) {
                // Too old to take back exactly: the counters stay as they are.
                return true;
            }

            Database::execute(
                'UPDATE `mailboxes` SET `trained_' . ($spam ? 'spam' : 'ham') . '` = GREATEST(0, `trained_' . ($spam ? 'spam' : 'ham') . '` - 1) WHERE `id` = ?',
                [$this->mailboxId]
            );

            return true;
        } catch (\Throwable $e) {
            Logger::warning('log.gecka_unlearn_failed', ['error' => $e->getMessage()]);

            return false;
        }
    }

    /** Rotation happens from this many newly learned mails of one class on. */
    private const ROTATE_AFTER = 2000;

    public static function isRotationDue(int $recentSpam, int $recentHam): bool
    {
        return max($recentSpam, $recentHam) >= self::ROTATE_AFTER;
    }

    public function rotate(): bool
    {
        $filter = $this->filter();
        if ($filter === null) {
            return false;
        }

        try {
            // Each rotation halves the older counts. It only makes sense once enough new
            // material has been learned since the last one.
            $tally = $this->storage->tally();
            $spam = $tally->recent(\Gecka\SpamFilter\Label::Spam);
            $ham = $tally->recent(\Gecka\SpamFilter\Label::Ham);
            if (!self::isRotationDue($spam, $ham)) {
                Logger::debug('log.gecka_rotate_skipped', ['mailbox' => $this->mailboxId, 'spam' => $spam, 'ham' => $ham, 'needed' => self::ROTATE_AFTER]);

                return true;
            }
            $this->inTransaction(static fn () => $filter->rotate());

            return true;
        } catch (\Throwable $e) {
            Logger::warning('log.gecka_rotate_failed', ['error' => $e->getMessage()]);

            return false;
        }
    }

    private function filter(): ?object
    {
        if ($this->filter !== null) {
            return $this->filter;
        }
        if (!$this->isAvailable()) {
            return null;
        }

        try {
            return $this->inTransaction(fn (): object => $this->createFilter());
        } catch (\Throwable $e) {
            Logger::warning('log.gecka_init_failed', ['error' => $e->getMessage()]);

            return null;
        }
    }

    private function createFilter(): object
    {
        $pdo = Database::pdo();
        $storage = new \Gecka\SpamFilter\Storage\PdoStorage($pdo, Database::prefix() . 'sf_mb' . $this->mailboxId . '_');
        $storage->install();
        Database::execute('CREATE TABLE IF NOT EXISTS `' . $this->learnedTable() . '` (`text_hash` CHAR(40) NOT NULL PRIMARY KEY, `generation` INTEGER NOT NULL)');
        $this->storage = $storage;

        $snapshotDir = Config::storage('bayes/' . $this->mailboxId);
        if (!is_dir($snapshotDir)) {
            @mkdir($snapshotDir, 0700, true);
        }

        $site = (new \Gecka\SpamFilter\Storage\FileSnapshotCache(
            $storage,
            $snapshotDir . '/site.snapshot'
        ))->load();

        $backgroundDir = Config::storage('background');
        $background = is_dir($backgroundDir) && $this->hasBackgrounds($backgroundDir)
            ? \Gecka\SpamFilter\Model\Background::load($backgroundDir, ['de', 'en'])
            : null;

        $this->filter = new \Gecka\SpamFilter\SpamFilter(
            site: $site,
            background: $background,
            storage: $storage,
        );

        return $this->filter;
    }

    private function learnedTable(): string
    {
        return Database::prefix() . 'sf_mb' . $this->mailboxId . '_learned';
    }

    /**
     * SQLite before PHP 8.4: PDO does not notice the library's "BEGIN IMMEDIATE",
     * its commit() fails and the database would stay locked. So we open the
     * transaction ourselves; the library then uses that one.
     *
     * @template T
     * @param callable():T $work
     * @return T
     */
    private function inTransaction(callable $work): mixed
    {
        if (PHP_VERSION_ID >= 80400 || !Database::isSqlite()) {
            return $work();
        }

        return Database::transaction(static function () use ($work): mixed {
            // Take the write lock right away, so that a second writer waits.
            Database::execute('UPDATE `settings` SET `key` = `key` WHERE 0');

            return $work();
        });
    }

    private function hasBackgrounds(string $dir): bool
    {
        $files = glob($dir . '/*.bin');

        return is_array($files) && $files !== [];
    }
}
