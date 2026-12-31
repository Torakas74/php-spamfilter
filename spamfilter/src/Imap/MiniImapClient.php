<?php

declare(strict_types=1);

namespace App\Imap;

use App\Support\Logger;

/**
 * Lean IMAP client over sockets (no extension, no third-party library).
 * Carries the PureDriver; also provides the UTF-7 encoding for folder names.
 */
final class MiniImapClient
{
    /** @var resource|null */
    private mixed $stream = null;
    private int $tagCounter = 0;
    private string $delimiter = '.';
    private ?int $uidValidity = null;
    /** @var array<int,string>|null */
    private ?array $capabilities = null;

    public function __construct(private readonly int $timeout = 15)
    {
    }

    /**
     * Connects and signs in.
     *
     * @throws \RuntimeException on connection or login errors
     */
    public function connect(
        string $host,
        int $port,
        string $encryption,
        bool $validateCert,
        string $username,
        string $password
    ): void {
        $host = trim($host);
        if ($host === '') {
            throw new \RuntimeException(\App\Support\Lang::t('x.imap_server_is_missing', 'IMAP server is missing.'));
        }

        $secure = $encryption === 'ssl' || $encryption === 'tls';
        $remote = ($secure ? 'ssl://' : 'tcp://') . $host . ':' . $port;

        $context = stream_context_create([
            'ssl' => [
                'verify_peer'       => $validateCert,
                'verify_peer_name'  => $validateCert,
                'allow_self_signed' => !$validateCert,
                'SNI_enabled'       => true,
                'peer_name'         => $host,
            ],
        ]);

        $errno = 0;
        $errstr = '';
        $stream = @stream_socket_client($remote, $errno, $errstr, $this->timeout, STREAM_CLIENT_CONNECT, $context);
        if ($stream === false) {
            throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.imap_connection_failed', 'IMAP connection failed: %s'), ($errstr !== '' ? $errstr : sprintf(\App\Support\Lang::t('x.server_not_reachable', 'Server not reachable (%s:%d)'), $host, $port))));
        }
        stream_set_timeout($stream, $this->timeout);
        $this->stream = $stream;

        $greeting = $this->readLine();
        if ($greeting === null || (!str_starts_with(strtoupper($greeting), '* OK') && !str_starts_with(strtoupper($greeting), '* PREAUTH'))) {
            $this->close();
            throw new \RuntimeException(\App\Support\Lang::t('x.imap_connection_failed_unexpected_server_gre', 'IMAP connection failed: unexpected server greeting.'));
        }

        if ($encryption === 'tls') {
            // STARTTLS: negotiate first, then encrypt.
            $this->command('STARTTLS');
            $crypto = @stream_socket_enable_crypto($stream, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
            if ($crypto !== true) {
                $this->close();
                throw new \RuntimeException(\App\Support\Lang::t('x.imap_connection_failed_starttls_could_not_be', 'IMAP connection failed: STARTTLS could not be negotiated.'));
            }
        }

        if (!str_starts_with(strtoupper($greeting), '* PREAUTH')) {
            $this->authenticate($username, $password);
        }
    }

    /**
     * Login via LOGIN. Servers that forbid this for security reasons
     * (LOGINDISABLED) are redirected to PLAIN – if offered.
     */
    private function authenticate(string $username, string $password): void
    {
        $capabilities = [];
        try {
            foreach ($this->command('CAPABILITY') as $line) {
                if (preg_match('/^\*\s+CAPABILITY\s+(.+)$/i', $line, $m) === 1) {
                    $capabilities = array_map('strtoupper', preg_split('/\s+/', trim($m[1])) ?: []);
                }
            }
        } catch (\Throwable) {
            $capabilities = [];
        }

        if (in_array('LOGINDISABLED', $capabilities, true) && in_array('AUTH=PLAIN', $capabilities, true)) {
            $token = base64_encode("\0" . $username . "\0" . $password);
            $this->command('AUTHENTICATE PLAIN ' . $token);

            return;
        }

        $this->command('LOGIN ' . $this->quote($username) . ' ' . $this->quote($password));
    }

    public function close(): void
    {
        if (is_resource($this->stream)) {
            try {
                $this->command('LOGOUT');
            } catch (\Throwable) {
                // does not matter
            }
            @fclose($this->stream);
        }
        $this->stream = null;
    }

    /**
     * All folders of the mailbox (decoded, without the server prefix).
     *
     * @return array<int,string>
     */
    public function listFolders(): array
    {
        $lines = $this->command('LIST "" "*"');
        $folders = [];
        foreach ($lines as $line) {
            $parsed = $this->parseListLine($line);
            if ($parsed === null) {
                continue;
            }
            [$delimiter, $name] = $parsed;
            if ($delimiter !== '') {
                $this->delimiter = $delimiter;
            }
            $decoded = $this->decodeMailboxName($name);
            if ($decoded !== '') {
                $folders[] = $decoded;
            }
        }

        return $folders;
    }

    public function delimiter(): string
    {
        return $this->delimiter;
    }

    /** Checks whether a folder can be opened (SELECT, without changing it). */
    public function folderExists(string $name): bool
    {
        if ($name === '') {
            return false;
        }
        try {
            $this->command('SELECT ' . $this->quote($this->encodeMailboxName($name)));

            return true;
        } catch (\Throwable) {
            return false;
        }
    }

    /** Creates a folder (CREATE). */
    public function createFolder(string $name): bool
    {
        try {
            $this->command('CREATE ' . $this->quote($this->encodeMailboxName($name)));

            return true;
        } catch (\Throwable $e) {
            Logger::warning('log.folder_create_failed', ['error' => $e->getMessage(), 'folder' => $name]);

            return false;
        }
    }

    /** Opens a folder (SELECT). */
    public function selectFolder(string $name): void
    {
        $this->uidValidity = null;
        foreach ($this->command('SELECT ' . $this->quote($this->encodeMailboxName($name))) as $line) {
            if (preg_match('/\[UIDVALIDITY (\d+)\]/i', $line, $m) === 1) {
                $this->uidValidity = (int) $m[1];
            }
        }
    }

    /** UIDVALIDITY of the folder opened last. */
    public function uidValidity(): ?int
    {
        return $this->uidValidity;
    }

    public function hasCapability(string $name): bool
    {
        if ($this->capabilities === null) {
            $this->capabilities = [];
            foreach ($this->command('CAPABILITY') as $line) {
                if (preg_match('/^\*\s+CAPABILITY\s+(.+)$/i', $line, $m) === 1) {
                    $this->capabilities = array_map('strtoupper', preg_split('/\s+/', trim($m[1])) ?: []);
                }
            }
        }

        return in_array(strtoupper($name), $this->capabilities, true);
    }

    /**
     * Sends a command and returns all response lines up to the tagged OK.
     *
     * @return array<int,string>
     * @throws \RuntimeException on NO/BAD or connection loss
     */
    private function command(string $command): array
    {
        return array_column($this->run($command), 'line');
    }

    /**
     * Like command(), additionally returns the literals ({n}) of each response.
     *
     * @param string|null $data payload for a command ending in {n} (APPEND)
     * @return array<int,array{line:string,literals:array<int,string>}>
     * @throws \RuntimeException on NO/BAD or connection loss
     */
    public function run(string $command, ?string $data = null): array
    {
        if (!is_resource($this->stream)) {
            throw new \RuntimeException(\App\Support\Lang::t('x.no_imap_connection', 'No IMAP connection.'));
        }
        // Line breaks are only allowed as part of a literal, otherwise a second command
        // could be smuggled in.
        $segments = preg_split('/(?<=\})\r\n/', $command) ?: [$command];
        foreach ($segments as $segment) {
            if (strpbrk($segment, "\r\n") !== false) {
                throw new \RuntimeException(\App\Support\Lang::t('x.invalid_imap_command', 'Invalid IMAP command.'));
            }
        }

        $tag = 'A' . (++$this->tagCounter);
        $segments[0] = $tag . ' ' . $segments[0];
        if ($data !== null) {
            $segments[] = $data;
        }
        foreach ($segments as $index => $segment) {
            if ($index > 0) {
                $answer = $this->readLine();
                if ($answer === null || !str_starts_with($answer, '+')) {
                    throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.imap_server_reports_an_error', 'IMAP server reports an error: %s'), ($answer ?? \App\Support\Lang::t('x.no_response', 'no response'))));
                }
            }
            $this->write($segment . "\r\n");
        }

        $responses = [];
        while (true) {
            $line = $this->readLine();
            if ($line === null) {
                throw new \RuntimeException(\App\Support\Lang::t('x.imap_connection_lost_no_response_from_the_se', 'IMAP connection lost (no response from the server).'));
            }
            if (str_starts_with($line, $tag . ' ')) {
                $rest = strtoupper(substr($line, strlen($tag) + 1));
                if (str_starts_with($rest, 'OK')) {
                    return $responses;
                }
                // Pass on the server's error messages without the password.
                throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.imap_server_reports_an_error', 'IMAP server reports an error: %s'), trim(substr($line, strlen($tag) + 1))));
            }

            $literals = [];
            while (preg_match('/\{(\d+)\}$/', $line, $m) === 1) {
                $literals[] = $this->readBytes((int) $m[1]);
                $line = substr($line, 0, -strlen($m[0])) . ($this->readLine() ?? '');
            }
            $responses[] = ['line' => $line, 'literals' => $literals];
        }
    }

    private function readBytes(int $length): string
    {
        $data = '';
        while (strlen($data) < $length) {
            $chunk = @fread($this->stream, min(65536, $length - strlen($data)));
            if ($chunk === false || $chunk === '') {
                throw new \RuntimeException(\App\Support\Lang::t('x.imap_connection_lost_incomplete_response', 'IMAP connection lost (incomplete response).'));
            }
            $data .= $chunk;
        }

        return $data;
    }

    private function write(string $data): void
    {
        $total = strlen($data);
        $written = 0;
        while ($written < $total) {
            $chunk = @fwrite($this->stream, substr($data, $written));
            if ($chunk === false || $chunk === 0) {
                throw new \RuntimeException(\App\Support\Lang::t('x.imap_connection_lost_writing_failed', 'IMAP connection lost (writing failed).'));
            }
            $written += $chunk;
        }
    }

    /** Reads a response line (up to CRLF) or null on timeout/abort. */
    private function readLine(): ?string
    {
        if (!is_resource($this->stream)) {
            return null;
        }
        // Read long lines (SEARCH over many messages) completely.
        $line = '';
        do {
            $chunk = @fgets($this->stream, 8192);
            if ($chunk === false) {
                return null;
            }
            $line .= $chunk;
        } while (!str_ends_with($chunk, "\n"));

        return rtrim($line, "\r\n");
    }

    /** Writes a string as an IMAP quoted string (or literal if necessary). */
    public function quote(string $value): string
    {
        // Control characters and non-ASCII follow as literal {n}.
        if (preg_match('/[\x00-\x1F\x7F\x80-\xFF]/', $value) === 1) {
            return '{' . strlen($value) . "}\r\n" . $value;
        }

        return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $value) . '"';
    }

    /**
     * Decode IMAP UTF-7 (RFC 3501 §5.1.3): "&AOQ-" → "ä".
     *
     * Deliberately without ext-imap: depending on the build, the PHP extension
     * returns UTF-16 instead of UTF-8; the pure PHP variant is the same everywhere.
     * "&-" stands for a real "&".
     */
    public static function decodeMailboxName(string $name): string
    {
        if (!str_contains($name, '&')) {
            return $name;
        }

        return (string) preg_replace_callback('/&([^-]*)-/', static function (array $m): string {
            if ($m[1] === '') {
                return '&';
            }
            $binary = base64_decode(str_replace(',', '/', $m[1]), true);
            if ($binary === false) {
                return $m[0];
            }
            // base64 yields the bytes of the UTF-16BE value in network order
            // (U+00E4 → "00 E4" → base64 "AOQ="). The PHP function however expects UTF-16
            // in the byte order of the platform (little-endian machine: "E4 00"), hence
            // swap the two bytes.
            $utf16 = '';
            for ($i = 0; $i < strlen($binary); $i += 2) {
                $utf16 .= ($binary[$i + 1] ?? "\0") . $binary[$i];
            }
            $utf8 = @mb_convert_encoding($utf16, 'UTF-8', 'UTF-16LE');

            return is_string($utf8) ? $utf8 : $m[0];
        }, $name);
    }

    /**
     * Encode IMAP UTF-7 (RFC 3501 §5.1.3): "ä" → "&AOQ-".
     *
     * Pure PHP variant (without ext-imap), so that encoding and decoding are
     * guaranteed to match.
     */
    public static function encodeMailboxName(string $name): string
    {
        $ascii = '';
        if (preg_match('/^[\x20-\x7E]*$/', $name) === 1) {
            return str_replace('&', '&-', $name);
        }

        $result = '';
        $length = strlen($name);
        $i = 0;
        while ($i < $length) {
            $char = $name[$i];
            $ord = ord($char);
            if ($ord >= 0x20 && $ord <= 0x7E) {
                $result .= $char === '&' ? '&-' : $char;
                $i++;

                continue;
            }
            // Collect a run of non-ASCII characters (valid UTF-8).
            $start = $i;
            while ($i < $length) {
                $ord = ord($name[$i]);
                if ($ord >= 0x20 && $ord <= 0x7E) {
                    break;
                }
                $i++;
            }
            $chunk = substr($name, $start, $i - $start);
            $utf16 = (string) mb_convert_encoding($chunk, 'UTF-16BE', 'UTF-8');
            // base64 (RFC 4648) → modified Base64 (RFC 3501): "/" becomes ",", the padding
            // is dropped.
            $encoded = rtrim(str_replace('/', ',', base64_encode($utf16)), '=');
            $result .= '&' . $encoded . '-';
        }

        return $result;
    }

    /**
     * Splits a LIST response line: "* LIST (\HasNoChildren) "." "INBOX.Spam"".
     *
     * @return array{0:string,1:string}|null [delimiter, folder name (raw)]
     */
    public static function parseListLine(string $line): ?array
    {
        if (preg_match('/^\*\s+LIST\s+\(([^)]*)\)\s+(NIL|"(?:\\\\.|[^"\\\\])*")\s+(.+)$/i', $line, $m) !== 1) {
            return null;
        }
        $delimiter = strtoupper($m[2]) === 'NIL' ? '' : stripcslashes(substr($m[2], 1, -1));
        $name = trim($m[3]);
        // The literal form {n}\r\n... (rarely used by servers for LIST) is not evaluated.
        if ($name === '' || str_starts_with($name, '{')) {
            return null;
        }
        if (strlen($name) >= 2 && str_starts_with($name, '"') && str_ends_with($name, '"')) {
            $name = stripcslashes(substr($name, 1, -1));
        }

        return [$delimiter, $name];
    }
}

