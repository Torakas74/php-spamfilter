<?php

declare(strict_types=1);

namespace App\Blacklist;

use App\Config\Config;
use App\Support\Logger;

/**
 * Loads the downloaded lists and answers membership questions.
 *
 * The lists are stored as sorted, cleaned text files in storage/lists/.
 * The check uses a binary search – that keeps memory use minimal even for the
 * million-entry Tranco list.
 */
final class SourceLoader
{
    /** @var array<string,CidrSet> */
    private static array $cidrCache = [];

    public static function listDir(): string
    {
        return Config::storage('lists');
    }

    public static function file(string $name): string
    {
        return self::listDir() . '/' . $name . '.txt';
    }

    public static function exists(string $name): bool
    {
        return is_file(self::file($name));
    }

    /** @return array<string,mixed> manifest of the lists (age, count, status) */
    public static function manifest(): array
    {
        $file = self::listDir() . '/manifest.json';
        if (!is_file($file)) {
            return [];
        }
        $data = json_decode((string) @file_get_contents($file), true);

        return is_array($data) ? $data : [];
    }

    /**
     * Checks whether a value is contained in a list.
     *
     * The lists are grouped into buckets (first byte of md5) and have an index
     * with the byte offsets. That makes the check fast regardless of the list size
     * and needs hardly any memory.
     */
    public static function contains(string $name, string $value): bool
    {
        $value = trim(mb_strtolower($value, 'UTF-8'));
        if ($value === '') {
            return false;
        }

        $file = self::file($name);
        $indexFile = self::file($name) . '.idx';
        if (!is_file($file) || !is_file($indexFile)) {
            return false;
        }

        $offsets = json_decode((string) @file_get_contents($indexFile), true);
        if (!is_array($offsets)) {
            return false;
        }

        $bucket = ord(md5($value, true)[0]);
        if (!isset($offsets[$bucket])) {
            return false;
        }

        $handle = @fopen($file, 'rb');
        if ($handle === false) {
            return false;
        }

        if (fseek($handle, (int) $offsets[$bucket]) !== 0) {
            fclose($handle);

            return false;
        }

        $found = false;
        while (($line = fgets($handle)) !== false) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            if (ord(md5($line, true)[0]) !== $bucket) {
                break; // End of the bucket
            }
            if ($line === $value) {
                $found = true;
                break;
            }
        }

        fclose($handle);

        return $found;
    }

    public static function cidr(string $name): ?CidrSet
    {
        if (isset(self::$cidrCache[$name])) {
            return self::$cidrCache[$name];
        }

        $file = self::file($name);
        if (!is_file($file)) {
            return null;
        }

        $set = new CidrSet();
        $handle = @fopen($file, 'rb');
        if ($handle === false) {
            return null;
        }
        while (($line = fgets($handle)) !== false) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, ';') || str_starts_with($line, '#')) {
                continue;
            }
            $parts = preg_split('/\s+/', $line) ?: [];
            $set->add((string) ($parts[0] ?? ''));
        }
        fclose($handle);

        self::$cidrCache[$name] = $set;

        return $set;
    }

    /** Age of a list in seconds (null if unknown). */
    public static function age(string $name): ?int
    {
        $file = self::file($name);
        if (!is_file($file)) {
            return null;
        }

        return max(0, time() - (int) filemtime($file));
    }

    /**
     * Downloads a list (only in the daily update job).
     *
     * @param array<string,mixed> $source
     * @return array{ok:bool,entries:int,message:string,changed:bool}
     */
    public static function download(string $name, array $source): array
    {
        $url = (string) ($source['url'] ?? '');
        if ($url === '') {
            return ['ok' => false, 'entries' => 0, 'message' => \App\Support\Lang::t('x.no_url_configured', 'no URL configured'), 'changed' => false];
        }

        $dir = self::listDir();
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }

        $key = $name === 'urlhaus' ? \App\Config\Settings::getString('sources.urlhaus.key', '') : '';
        if (str_contains($url, '{key}') && $key === '') {
            return ['ok' => false, 'entries' => 0, 'message' => \App\Support\Lang::t('x.no_auth_key_configured', 'no Auth Key configured'), 'changed' => false];
        }

        $context = stream_context_create([
            'http' => [
                'timeout'         => 30,
                'follow_location' => 1,
                'max_redirects'   => 3,
                'user_agent'      => 'Spamfilter/1.0 (+Shared-Hosting)',
                'ignore_errors'   => false,
            ],
            'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
        ]);

        $body = false;
        $msg = \App\Support\Lang::t('x.unknown_error', 'unknown error');
        foreach (array_merge([$url], (array) ($source['fallback_urls'] ?? [])) as $candidate) {
            error_clear_last();
            $body = @file_get_contents(str_replace('{key}', rawurlencode($key), (string) $candidate), false, $context, 0, 20 * 1024 * 1024);
            if ($body !== false) {
                break;
            }

            $msg = error_get_last()['message'] ?? $msg;
            if (isset($http_response_header)) {
                $msg .= ' (' . ($http_response_header[0] ?? 'HTTP/1.1') . ')';
            }
            // The auth key is part of the address and must not end up in the log.
            $msg = self::redact($msg, $key);
            Logger::error('log.list_download_failed', ['source' => $name, 'url' => $candidate, 'error' => $msg]);
        }

        if ($body === false) {
            return [
                'ok'      => false,
                'entries' => 0,
                'message' => sprintf(\App\Support\Lang::t('x.download_failed', 'Download failed: %s'), $msg),
                'changed' => false,
            ];
        }

        $target = self::file($name);
        $previous = is_file($target) ? @file_get_contents($target) : false;
        $entries = self::writeList($name, $body);
        if ($entries <= 0) {
            return [
                'ok'      => false,
                'entries' => 0,
                'message' => \App\Support\Lang::t('x.list_contained_no_usable_entries_the_old_lis', 'List contained no usable entries – the old list is kept'),
                'changed' => false,
            ];
        }

        $newContent = (string) @file_get_contents($target);
        $changed = $previous === false || $previous !== $newContent;

        return [
            'ok'      => true,
            'entries' => $entries,
            'message' => sprintf($changed ? \App\Support\Lang::t('x.entries', '%d entries') : \App\Support\Lang::t('entries_unchanged', '%d entries (unchanged)'), $entries),
            'changed' => $changed,
        ];
    }

    public static function redact(string $message, string $key): string
    {
        return $key === '' ? $message : str_replace([rawurlencode($key), $key], '***', $message);
    }

    /**
     * Writes the list cleaned, grouped into buckets and with an index.
     */
    public static function writeList(string $name, string $content): int
    {
        $kind = (string) (SourceRegistry::get($name)['kind'] ?? 'text');
        $lines = preg_split("/\r\n|\n|\r/", $content) ?: [];

        $clean = [];
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#') || str_starts_with($line, ';')) {
                continue;
            }
            if ($kind === 'cidr') {
                $parts = preg_split('/\s+/', $line) ?: [];
                $line = (string) ($parts[0] ?? '');
            } elseif ($kind === 'ranked_domain') {
                $parts = explode(',', $line);
                $line = trim((string) ($parts[1] ?? ''));
            } elseif ($kind === 'hostfile') {
                // Line format: "127.0.0.1<Tab>host"
                $parts = preg_split('/\s+/', $line) ?: [];
                $line = UrlMatcher::host('http://' . ($parts[1] ?? ''));
            } elseif ($kind === 'url') {
                $line = UrlMatcher::normalize($line);
                if ($line === '') {
                    continue;
                }
            } else {
                $line = mb_strtolower($line, 'UTF-8');
            }

            if ($line !== '') {
                $clean[$line] = $line;
            }
        }

        // Group into buckets (first byte of md5) and write the index.
        $buckets = array_fill(0, 256, []);
        foreach (array_keys($clean) as $value) {
            $buckets[ord(md5((string) $value, true)[0])][] = (string) $value;
        }

        $target = self::file($name);
        $tmp = $target . '.part';
        $handle = @fopen($tmp, 'wb');
        if ($handle === false) {
            Logger::error('log.list_open_failed', ['source' => $name]);

            return 0;
        }

        $offsets = [];
        $count = 0;
        foreach ($buckets as $bucket => $items) {
            if ($items === []) {
                continue;
            }
            $offsets[$bucket] = (int) ftell($handle);
            foreach ($items as $item) {
                fwrite($handle, $item . "\n");
                $count++;
            }
        }
        fclose($handle);
        @chmod($tmp, 0640);

        @file_put_contents($target . '.idx.part', (string) json_encode($offsets), LOCK_EX);
        if (!@rename($tmp, $target) || !@rename($target . '.idx.part', $target . '.idx')) {
            @unlink($tmp);
            @unlink($target . '.idx.part');
            Logger::error('log.list_write_failed', ['source' => $name]);

            return 0;
        }

        return $count;
    }
}
