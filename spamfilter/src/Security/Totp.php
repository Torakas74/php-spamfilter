<?php

declare(strict_types=1);

namespace App\Security;

/**
 * TOTP according to RFC 6238 (HMAC-SHA1, 6 digits, 30 seconds).
 *
 * Own implementation, because the established PHP package is currently not
 * available and the QR library endroid/qr-code would require PHP 8.5.
 * The core computation is checked against the RFC 6238 test vectors (selfTest()).
 */
final class Totp
{
    private const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    private const PERIOD   = 30;

    public static function generateSecret(int $length = 32): string
    {
        return self::base32Encode(random_bytes($length));
    }

    public static function base32Encode(string $binary): string
    {
        $bits = '';
        $bytes = unpack('C*', $binary) ?: [];
        foreach ($bytes as $byte) {
            $bits .= str_pad(decbin($byte), 8, '0', STR_PAD_LEFT);
        }

        $output = '';
        foreach (str_split($bits, 5) as $chunk) {
            $chunk = str_pad($chunk, 5, '0', STR_PAD_RIGHT);
            $output .= self::ALPHABET[bindec($chunk)];
        }

        // Pad to a multiple of 8 characters (RFC 4648), so that the value looks the same
        // everywhere, even if the decoder removes the padding itself.
        $remainder = strlen($output) % 8;
        if ($remainder !== 0) {
            $output .= str_repeat('=', 8 - $remainder);
        }

        return $output;
    }

    public static function base32Decode(string $base32): string
    {
        $base32 = strtoupper(preg_replace('/[^A-Z2-7]/i', '', $base32) ?? '');
        if ($base32 === '') {
            return '';
        }

        $bits = '';
        $length = strlen($base32);
        for ($i = 0; $i < $length; $i++) {
            $index = strpos(self::ALPHABET, $base32[$i]);
            if ($index === false) {
                continue;
            }
            $bits .= str_pad(decbin($index), 5, '0', STR_PAD_LEFT);
        }

        $binary = '';
        foreach (str_split($bits, 8) as $chunk) {
            if (strlen($chunk) === 8) {
                $binary .= chr(bindec($chunk));
            }
        }

        return $binary;
    }

    public static function codeAt(string $secret, int $timestamp, int $digits = 6): string
    {
        $key = self::base32Decode($secret);
        if ($key === '') {
            return '';
        }

        $counter = intdiv($timestamp, self::PERIOD);
        $binCounter = pack('N*', 0) . pack('N*', $counter);
        $hash = hash_hmac('sha1', $binCounter, $key, true);

        $offset = ord($hash[strlen($hash) - 1]) & 0x0F;
        $value = ((ord($hash[$offset]) & 0x7F) << 24)
            | ((ord($hash[$offset + 1]) & 0xFF) << 16)
            | ((ord($hash[$offset + 2]) & 0xFF) << 8)
            | (ord($hash[$offset + 3]) & 0xFF);

        $code = (string) ($value % (10 ** $digits));

        return str_pad($code, $digits, '0', STR_PAD_LEFT);
    }

    public static function currentCode(string $secret, int $digits = 6): string
    {
        return self::codeAt($secret, time(), $digits);
    }

    /** Checks the code with a time window of ±window steps. */
    public static function verify(string $secret, string $code, int $window = 1): bool
    {
        $code = preg_replace('/\D/', '', $code) ?? '';
        if ($code === '' || $secret === '') {
            return false;
        }

        $timestamp = time();
        for ($offset = -$window; $offset <= $window; $offset++) {
            $candidate = self::codeAt($secret, $timestamp + $offset * self::PERIOD);
            if ($candidate !== '' && hash_equals($candidate, $code)) {
                return true;
            }
        }

        return false;
    }

    public static function provisioningUri(string $secret, string $account, string $issuer = 'Spamfilter'): string
    {
        return 'otpauth://totp/' . rawurlencode($issuer . ':' . $account) . '?' . http_build_query([
            'secret'    => $secret,
            'issuer'    => $issuer,
            'algorithm' => 'SHA1',
            'digits'    => 6,
            'period'    => self::PERIOD,
        ]);
    }

    /**
     * Checks the core computation against the official RFC 6238 test vectors.
     * (SHA1, 8 digits, secret "12345678901234567890")
     */
    public static function selfTest(): bool
    {
        $secret = self::base32Encode('12345678901234567890');
        $vectors = [
            59           => '94287082',
            1111111109   => '07081804',
            1111111111   => '14050471',
            1234567890   => '89005924',
            2000000000   => '69279037',
            20000000000  => '65353130',
        ];

        foreach ($vectors as $timestamp => $expected) {
            if (self::codeAt($secret, (int) $timestamp, 8) !== $expected) {
                return false;
            }
        }

        return true;
    }
}
