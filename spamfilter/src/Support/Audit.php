<?php

declare(strict_types=1);

namespace App\Support;

use App\Config\Database;
use App\Support\Request;

/**
 * Audit log for administrative changes.
 * Never contains passwords, tokens or mail contents.
 */
final class Audit
{
    private const SECRET_HINTS = ['password', 'passwd', 'secret', 'token', 'hash', 'code', 'key'];

    public static function log(string $action, string $entity = '', string $entityId = '', array $details = []): void
    {
        try {
            Database::execute(
                'INSERT INTO `audit_log` (`actor`, `action`, `entity`, `entity_id`, `details`, `ip`) VALUES (?, ?, ?, ?, ?, ?)',
                [
                    substr(\App\Security\Auth::actor(), 0, 100),
                    substr($action, 0, 60),
                    substr($entity, 0, 60),
                    substr($entityId, 0, 60),
                    self::encode($details),
                    PHP_SAPI === 'cli' ? 'cli' : Request::ip(),
                ]
            );
        } catch (\Throwable $e) {
            Logger::error('log.audit_failed', ['error' => $e->getMessage(), 'action' => $action]);
        }
    }

    /** @param array<string,mixed> $details */
    private static function encode(array $details): string
    {
        $safe = [];
        foreach ($details as $key => $value) {
            $name = strtolower((string) $key);
            foreach (self::SECRET_HINTS as $hint) {
                if (str_contains($name, $hint)) {
                    $value = '[redacted]';
                    break;
                }
            }
            if (is_scalar($value) || $value === null) {
                $safe[$key] = $value;
            } else {
                $safe[$key] = '[' . (is_array($value) ? sprintf(\App\Support\Lang::t('x.entries', '%d entries'), count($value)) : get_debug_type($value)) . ']';
            }
        }

        return (string) json_encode($safe, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }
}
