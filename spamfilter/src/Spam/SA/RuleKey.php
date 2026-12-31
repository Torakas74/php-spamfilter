<?php

declare(strict_types=1);

namespace App\Spam\SA;

use App\Config\Config;

/**
 * The public key of the SpamAssassin channel: check whether there is a different
 * version remotely, and replace the local file.
 *
 * The key is the trust anchor of the rule updates. A different primary key is
 * therefore only taken over after explicit confirmation.
 */
final class RuleKey
{
    public const URL = 'https://spamassassin.apache.org/updates/GPG.KEY';

    /** Primary key of the project, see valid_GPG in sa-update. */
    public const PRIMARY = '5E541DC959CB8BAC7C78DFDC4056A61A5244EC45';

    public static function file(): string
    {
        return APP_ROOT . '/resources/sa-update-pubkey.asc';
    }

    /** Result of the last check. @return ?array<string,mixed> */
    public static function lastCheck(): ?array
    {
        $data = json_decode((string) @file_get_contents(Config::storage('sa-key-status.json')), true);

        return is_array($data) ? $data : null;
    }

    /**
     * Reads the fingerprints from an ASCII key (OpenPGP, version 4).
     * Needs neither ext-gnupg nor a gpg binary.
     *
     * @return ?array{primary:array<int,string>,sub:array<int,string>,data:string} null if unreadable
     */
    public static function parse(string $armored): ?array
    {
        if (preg_match_all('/-----BEGIN PGP PUBLIC KEY BLOCK-----\r?\n(.*?)-----END PGP PUBLIC KEY BLOCK-----/s', $armored, $blocks) < 1) {
            return null;
        }

        $data = '';
        foreach ($blocks[1] as $block) {
            $base64 = '';
            $inBody = false;
            foreach (preg_split('/\r?\n/', $block) ?: [] as $line) {
                $line = trim($line);
                // Header lines such as "Version: ..." end at the empty line.
                if (!$inBody && ($line === '' || str_contains($line, ':'))) {
                    $inBody = $line === '';
                    continue;
                }
                if (str_starts_with($line, '=')) {
                    break; // Checksum
                }
                $inBody = true;
                $base64 .= $line;
            }
            $binary = base64_decode($base64, true);
            if ($binary === false) {
                return null;
            }
            $data .= $binary;
        }

        $result = ['primary' => [], 'sub' => [], 'data' => $data];
        $length = strlen($data);
        for ($pos = 0; $pos < $length;) {
            $header = ord($data[$pos++]);
            if (($header & 0x80) === 0) {
                return null;
            }
            if (($header & 0x40) !== 0) { // new packet format
                $tag = $header & 0x3f;
                $first = $pos < $length ? ord($data[$pos++]) : 255;
                if ($first < 192) {
                    $size = $first;
                } elseif ($first < 224 && $pos < $length) {
                    $size = (($first - 192) << 8) + ord($data[$pos++]) + 192;
                } elseif ($first === 255 && $pos + 4 <= $length) {
                    $size = (int) hexdec(bin2hex(substr($data, $pos, 4)));
                    $pos += 4;
                } else {
                    return null;
                }
            } else {
                $tag = ($header >> 2) & 0x0f;
                $bytes = [1, 2, 4, 0][$header & 0x03];
                if ($bytes === 0 || $pos + $bytes > $length) {
                    return null;
                }
                $size = (int) hexdec(bin2hex(substr($data, $pos, $bytes)));
                $pos += $bytes;
            }
            if ($pos + $size > $length) {
                return null;
            }

            if ($tag === 6 || $tag === 14) {
                $body = substr($data, $pos, $size);
                if ($size > 0xffff || ($body[0] ?? '') !== "\x04") {
                    return null;
                }
                $result[$tag === 6 ? 'primary' : 'sub'][] = strtoupper(sha1("\x99" . pack('n', $size) . $body));
            }
            $pos += $size;
        }

        return $result['primary'] === [] ? null : $result;
    }

    /**
     * Compares the local with the remote version.
     *
     * identical  same content
     * same_keys  same keys, signatures or details differ
     * new_subkey same primary key, different subkeys
     * missing    the file is missing locally, the primary key is the expected one
     * foreign    unknown primary key
     */
    public static function compare(?string $local, string $remote): ?string
    {
        $new = self::parse($remote);
        if ($new === null) {
            return null;
        }
        $old = $local === null ? null : self::parse($local);

        $trusted = array_merge([self::PRIMARY], $old['primary'] ?? []);
        if (array_diff($new['primary'], $trusted) !== []) {
            return 'foreign';
        }
        if ($old === null) {
            return 'missing';
        }
        if ($old['data'] === $new['data']) {
            return 'identical';
        }
        $keys = static function (array $k): array {
            $all = array_merge($k['primary'], $k['sub']);
            sort($all);

            return $all;
        };

        return $keys($old) === $keys($new) ? 'same_keys' : 'new_subkey';
    }

    /**
     * Downloads the key and remembers the result.
     *
     * @return array<string,mixed>
     */
    public static function check(): array
    {
        $remote = self::download();
        $state = $remote === null ? null : self::compare(self::local(), $remote);
        $keys = $state === null ? null : self::parse($remote);

        $result = [
            'at'          => time(),
            'state'       => $state ?? 'unreachable',
            'sha256'      => $state === null ? '' : hash('sha256', $remote),
            'fingerprints' => $keys === null ? [] : array_merge($keys['primary'], $keys['sub']),
        ];
        @file_put_contents(Config::storage('sa-key-status.json'), json_encode($result), LOCK_EX);

        return $result;
    }

    /**
     * Replaces the local file with exactly the version checked before.
     * The previous file is kept as .bak.
     *
     * @return string 'ok', 'unreachable', 'changed', 'unconfirmed' or 'not_writable'
     */
    public static function replace(string $expectedSha256, bool $confirmForeign): string
    {
        $remote = self::download();
        if ($remote === null) {
            return 'unreachable';
        }
        $state = self::compare(self::local(), $remote);
        if ($state === null || !hash_equals(hash('sha256', $remote), $expectedSha256)) {
            return 'changed';
        }
        if ($state === 'foreign' && !$confirmForeign) {
            return 'unconfirmed';
        }

        $file = self::file();
        if (!is_dir(dirname($file)) && !@mkdir(dirname($file), 0755, true)) {
            return 'not_writable';
        }
        if (is_file($file) && !@copy($file, $file . '.bak')) {
            return 'not_writable';
        }
        if (@file_put_contents($file . '.part', $remote, LOCK_EX) !== strlen($remote) || !@rename($file . '.part', $file)) {
            @unlink($file . '.part');

            return 'not_writable';
        }
        self::check();

        return 'ok';
    }

    private static function local(): ?string
    {
        return is_file(self::file()) ? (string) file_get_contents(self::file()) : null;
    }

    private static function download(): ?string
    {
        $context = stream_context_create(['http' => [
            'follow_location' => 0,
            'timeout'         => 20,
            'header'          => 'User-Agent: SpamAssassin-Update-PHP/1.0',
        ]]);
        $body = @file_get_contents(self::URL, false, $context, 0, 200000);
        $status = $http_response_header[0] ?? '';

        return $body !== false && preg_match('~^HTTP/\S+ 200\b~', $status) === 1 ? $body : null;
    }
}
