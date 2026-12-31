<?php

declare(strict_types=1);

namespace App\Security;

use App\Config\Config;
use RuntimeException;

/**
 * AES-256-GCM for all secrets (IMAP/SMTP passwords, TOTP secret).
 *
 * Format: base64(nonce ‖ ciphertext ‖ tag)
 * The key comes exclusively from the environment (APP_ENCRYPTION_KEY).
 * The AAD ties a ciphertext to its context, so that it cannot be copied into
 * another mailbox.
 */
final class Crypto
{
    private const CIPHER = 'aes-256-gcm';
    private const NONCE_LENGTH = 12;
    private const TAG_LENGTH = 16;

    public static function encrypt(string $plaintext, string $aad = ''): string
    {
        $key = Config::encryptionKey();
        $nonce = random_bytes(self::NONCE_LENGTH);

        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, self::CIPHER, $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad, self::TAG_LENGTH);
        if ($ciphertext === false) {
            throw new RuntimeException(\App\Support\Lang::t('x.encryption_failed', 'Encryption failed.'));
        }

        return base64_encode($nonce . $ciphertext . $tag);
    }

    public static function decrypt(string $payload, string $aad = ''): string
    {
        $key = Config::encryptionKey();
        $raw = base64_decode($payload, true);
        if ($raw === false || strlen($raw) <= self::NONCE_LENGTH + self::TAG_LENGTH) {
            throw new RuntimeException(\App\Support\Lang::t('x.invalid_encrypted_data', 'Invalid encrypted data.'));
        }

        $nonce      = substr($raw, 0, self::NONCE_LENGTH);
        $tag        = substr($raw, -self::TAG_LENGTH);
        $ciphertext = substr($raw, self::NONCE_LENGTH, -self::TAG_LENGTH);

        $plaintext = openssl_decrypt($ciphertext, self::CIPHER, $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad);
        if ($plaintext === false) {
            throw new RuntimeException(\App\Support\Lang::t('x.decryption_failed_key_or_aad_do_not_match', 'Decryption failed (key or AAD do not match).'));
        }

        return $plaintext;
    }

    /** Decrypts and returns null instead of an exception. */
    public static function tryDecrypt(?string $payload, string $aad = ''): ?string
    {
        if ($payload === null || $payload === '') {
            return null;
        }
        try {
            return self::decrypt($payload, $aad);
        } catch (\Throwable $e) {
            \App\Support\Logger::warning('log.decrypt_failed', ['aad' => $aad, 'error' => $e->getMessage()]);
            return null;
        }
    }

    public static function randomToken(int $bytes = 32): string
    {
        return bin2hex(random_bytes($bytes));
    }
}
