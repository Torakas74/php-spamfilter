<?php

declare(strict_types=1);

namespace App\Spam;

use App\Support\Logger;

/**
 * Factory for the Bayes backend of a mailbox.
 *
 * Fallback chain: requested backend → gecka → byjg → custom.
 * The way actually active is always shown, never swapped silently.
 */
final class BayesClassifier
{
    /**
     * @param array<string,mixed> $mailbox
     */
    public static function forMailbox(array $mailbox): BayesBackend
    {
        $id = (int) ($mailbox['id'] ?? 0);
        $preferred = (string) ($mailbox['bayes_backend'] ?? 'gecka');

        return self::resolve($preferred, $id);
    }

    public static function resolve(string $preferred, int $mailboxId): BayesBackend
    {
        $candidates = [];
        $preferred = strtolower(trim($preferred));
        if ($preferred !== '') {
            $candidates[] = $preferred;
        }
        foreach (['gecka', 'byjg', 'custom'] as $name) {
            if (!in_array($name, $candidates, true)) {
                $candidates[] = $name;
            }
        }

        foreach ($candidates as $name) {
            $backend = self::create($name, $mailboxId);
            if ($backend !== null && $backend->isAvailable()) {
                Logger::debug('log.bayes_selected', ['mailbox' => $mailboxId, 'backend' => $name]);
                return $backend;
            }
            Logger::debug('log.bayes_unavailable', ['mailbox' => $mailboxId, 'backend' => $name]);
        }

        Logger::warning('log.bayes_fallback', ['mailbox' => $mailboxId]);
        return new CustomBackend($mailboxId);
    }

    public static function create(string $name, int $mailboxId): ?BayesBackend
    {
        return match (strtolower(trim($name))) {
            'gecka'  => new GeckaBackend($mailboxId),
            'byjg'   => new ByjgBackend($mailboxId),
            'custom' => new CustomBackend($mailboxId),
            default  => null,
        };
    }

    /**
     * Overview for the interface.
     *
     * @return array<int,array{name:string,available:bool,reason:string}>
     */
    public static function overview(int $mailboxId): array
    {
        $rows = [];
        foreach (['gecka', 'byjg', 'custom'] as $name) {
            $backend = self::create($name, $mailboxId);
            if ($backend === null) {
                continue;
            }
            $status = $backend->status();
            $rows[] = [
                'name'      => $name,
                'available' => (bool) $status['available'],
                'reason'    => (string) $status['reason'],
            ];
        }

        return $rows;
    }
}
