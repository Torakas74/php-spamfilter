<?php

declare(strict_types=1);

namespace App\Spam\SA;

/**
 * Checks downloaded rule archives before anything of them is unpacked.
 */
final class ArchiveVerifier
{
    /** Compares the archive with the content of the .sha512 or .sha256 file. */
    public static function checksumMatches(string $archive, string $checksumFile): bool
    {
        return preg_match('/^\s*([a-f0-9]{128}|[a-f0-9]{64})\b/i', $checksumFile, $m) === 1
            && hash_equals(strtolower($m[1]), hash(strlen($m[1]) === 128 ? 'sha512' : 'sha256', $archive));
    }

    /**
     * Checks the detached GPG signature against the given key.
     * Requires ext-gnupg.
     */
    public static function signatureValid(string $archive, string $signature, string $publicKeys, string $homeDir): bool
    {
        if (!is_dir($homeDir) && !mkdir($homeDir, 0700, true)) {
            return false;
        }
        // Own, empty keyring: only the keys passed in count.
        putenv('GNUPGHOME=' . $homeDir);
        try {
            $gpg = new \gnupg();
            $imported = $gpg->import($publicKeys);
            if (!is_array($imported) || ($imported['imported'] ?? 0) + ($imported['unchanged'] ?? 0) === 0) {
                return false;
            }

            $trusted = [];
            foreach ($gpg->keyinfo('') ?: [] as $key) {
                foreach ($key['subkeys'] ?? [] as $subkey) {
                    $trusted[] = (string) ($subkey['fingerprint'] ?? '');
                }
            }

            // verify() returns an array for invalid signatures too: what matters are status
            // and fingerprint.
            foreach ($gpg->verify($archive, $signature) ?: [] as $result) {
                if (($result['status'] ?? 1) === 0 && in_array($result['fingerprint'] ?? '', $trusted, true)) {
                    return true;
                }
            }

            return false;
        } finally {
            putenv('GNUPGHOME');
        }
    }
}
