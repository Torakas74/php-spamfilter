<?php

declare(strict_types=1);

namespace App\Imap;

use App\Support\Logger;

/**
 * IMAP driver based on ext-imap.
 *
 * The connection is set up via ssilence/php-imap-client if the package is
 * present; the message operations run directly through the native imap_*
 * functions on the stream released by the client. Without the package the
 * connection is made directly with imap_open() – the functions of the driver
 * remain identical.
 *
 * Principle: only PEEK is used, so that the filter never changes the read status
 * of a message.
 */
final class NativeDriver implements ImapDriver
{
    private mixed $client = null;
    private mixed $stream = null;
    /**
     * Server identifier in the form "{host:port/imap/ssl}".
     *
     * For imap_reopen(), imap_append() and imap_createmailbox() c-client expects the
     * same "{host:port/...}" prefix as for imap_open(); only then does it associate
     * the name with the existing connection. Without the prefix it reads the name as
     * a local mailbox path: on Linux e.g. "INBOX" then opens the empty local mailbox,
     * and "INBOX.Spam" does return true but sends no SELECT to the server.
     * Only imap_mail_move() gets the folder name without the prefix, because there
     * c-client sends it to the server literally as the COPY target.
     */
    private string $serverSpec = '';
    private string $selected = '';
    private string $delimiter = '.';
    /** @var array<int,string>|null */
    private ?array $folderCache = null;

    public function __construct(private readonly int $timeout = 15)
    {
    }

    /**
     * Checks whether the required functions of ext-imap can really be called.
     *
     * extension_loaded('imap') alone is not enough: on some servers the extension is
     * loaded, but individual functions are blocked via disable_functions or do not
     * exist in that version. A call would otherwise abort with
     * "Call to undefined function".
     */
    public static function isAvailable(): bool
    {
        return extension_loaded('imap')
            && function_exists('imap_open')
            && function_exists('imap_search')
            && function_exists('imap_fetchheader')
            && function_exists('imap_fetchbody');
    }

    public function connect(ImapConfig $config): void
    {
        if (!self::isAvailable()) {
            throw new \RuntimeException(\App\Support\Lang::t('x.ext_imap_is_not_available_on_this_server', 'ext-imap is not available on this server.'));
        }

        $suffix = match ($config->encryption) {
            'tls'   => 'tls',
            'none'  => 'notls',
            default => 'ssl',
        };
        if (!$config->validateCert) {
            $suffix .= '/novalidate-cert';
        }

        $this->serverSpec = '{' . $config->host . ':' . $config->port . '/imap/' . $suffix . '}';

        $params = ['timeout' => $this->timeout];

        if (class_exists(\SSilence\ImapClient\ImapClient::class)) {
            try {
                $this->client = new \SSilence\ImapClient\ImapClient([
                    'flags' => [
                        'service'              => \SSilence\ImapClient\Connection\ImapConnect::SERVICE_IMAP,
                        'encrypt'              => $config->encryption === 'tls'
                            ? \SSilence\ImapClient\Connection\ImapConnect::ENCRYPT_TLS
                            : \SSilence\ImapClient\Connection\ImapConnect::ENCRYPT_SSL,
                        'validateCertificates' => $config->validateCert
                            ? \SSilence\ImapClient\Connection\ImapConnect::VALIDATE_CERT
                            : \SSilence\ImapClient\Connection\ImapConnect::NOVALIDATE_CERT,
                    ],
                    'mailbox' => [
                        'remote_system_name' => $config->host,
                        'port'              => $config->port,
                        'mailbox_name'      => '',
                    ],
                    'connect' => [
                        'username'  => $config->username,
                        'password'  => $config->password,
                        'options'   => 0,
                        'n_retries' => 1,
                        'params'    => $params,
                    ],
                ]);
                $this->stream = $this->client->getImap();

                if ($this->stream === null) {
                    throw new \RuntimeException(\App\Support\Lang::t('x.imap_connection_failed_2', 'IMAP connection failed.'));
                }

                return;
            } catch (\Throwable $e) {
                Logger::warning('log.imap_library_fallback', [
                    'error' => $e->getMessage(),
                ]);
                $this->client = null;
            }
        }

        $stream = @imap_open(
            $this->serverSpec . 'INBOX',
            $config->username,
            $config->password,
            0,
            1,
            $params
        );

        if ($stream === false) {
            $last = imap_last_error();
            throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.imap_connection_failed', 'IMAP connection failed: %s'), ($last !== false ? $last : \App\Support\Lang::t('x.unknown_error', 'unknown error'))));
        }

        $this->stream = $stream;
    }

    public function close(): void
    {
        if ($this->stream !== null) {
            try {
                @imap_close($this->stream);
            } catch (\Throwable) {
                // Connection already closed
            }
        }
        $this->stream = null;
        $this->client = null;
        $this->folderCache = null;
    }

    public function isConnected(): bool
    {
        return $this->stream !== null;
    }

    public function selectFolder(string $folder): void
    {
        if ($this->stream === null) {
            \App\Support\Logger::error('log.imap_no_stream');
            throw new \RuntimeException(\App\Support\Lang::t('x.no_imap_connection', 'No IMAP connection.'));
        }

        $this->selected = $folder;
        $encoded = self::encodeFolderName($folder);
        // c-client interprets a folder name passed without a prefix as a local mailbox
        // name; without "{host:port/...}" it may open the local mailbox instead of the
        // one on the server – which explains "INBOX empty" and "the same emails in every
        // folder".
        // So pass the server specification as a prefix.
        imap_errors(); // Empty the error stack before reopening
        $ok = @imap_reopen($this->stream, $this->serverSpec . $encoded);
        if ($ok === false) {
            $last = imap_last_error();
            \App\Support\Logger::warning('log.imap_select_failed', ['error' => ($last !== false ? $last : $folder)]);
            throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.folder_could_not_be_opened', 'Folder could not be opened: %s'), ($last !== false ? $last : $folder)));
        }
        $reopenErrors = imap_errors(); // Check for errors caused by the reopen
        if (is_array($reopenErrors) && $reopenErrors !== []) {
            \App\Support\Logger::warning('log.imap_select_retry_failed', ['error' => implode(', ', $reopenErrors)]);
            throw new \RuntimeException(\App\Support\Lang::t('x.folder_could_not_be_opened_imap_error_after', 'Folder could not be opened (IMAP error after reconnect).'));
        }
    }

    public function uidValidity(): ?int
    {
        if ($this->stream === null || $this->selected === '') {
            return null;
        }
        $status = @imap_status($this->stream, $this->serverSpec . self::encodeFolderName($this->selected), SA_UIDVALIDITY);

        return is_object($status) && isset($status->uidvalidity) ? (int) $status->uidvalidity : null;
    }

    public function listFolders(): array
    {
        if ($this->folderCache !== null) {
            return $this->folderCache;
        }
        if ($this->stream === null) {
            throw new \RuntimeException(\App\Support\Lang::t('x.no_imap_connection', 'No IMAP connection.'));
        }

        // imap_list() expects three arguments: stream, reference and pattern.
        // The reference MUST have the form "{host:port/imap/ssl}" – with a plain name or
        // an empty value PHP rejects the function without sending anything at all. The
        // server itself never sees the reference: c-client sends "LIST "" *" because the
        // host matches the current connection.
        $list = @imap_list($this->stream, $this->serverSpec, '*');
        if (!is_array($list) || $list === []) {
            // Fallback: imap_getmailboxes() returns the names and delimiter in one call.
            $list = [];
            foreach ((array) @imap_getmailboxes($this->stream, $this->serverSpec, '*') as $box) {
                if (is_object($box) && isset($box->name)) {
                    $list[] = (string) $box->name;
                    if (isset($box->delimiter) && is_string($box->delimiter) && $box->delimiter !== '') {
                        $this->delimiter = $box->delimiter;
                    }
                }
            }
        }
        if ($list === []) {
            $last = imap_last_error();
            if ($last !== false) {
                throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.folder_list_could_not_be_retrieved', 'Folder list could not be retrieved: %s'), $last));
            }

            return [];
        }

        $folders = [];
        foreach ($list as $entry) {
            $name = (string) $entry;
            if ($this->serverSpec !== '' && str_starts_with($name, $this->serverSpec)) {
                $name = substr($name, strlen($this->serverSpec));
            }
            $folders[] = self::decodeFolderName($name);
        }
        $folders = array_values(array_unique($folders));

        if ($folders !== []) {
            $this->delimiter = $this->detectDelimiter($folders);
        }
        $this->folderCache = $folders;

        return $folders;
    }

    /**
     * Decodes an IMAP folder name (modified UTF-7, RFC 3501) to UTF-8.
     *
     * Depending on platform/version, ext-imap already returns UTF-8 or still UTF-7;
     * on some builds (Windows) imap_utf7_decode() may also return UTF-16 bytes
     * instead of UTF-8. So decoding only happens if the name actually contains
     * "&…-" sequences.
     */
    public static function decodeFolderName(string $name): string
    {
        if (!str_contains($name, '&')) {
            return $name;
        }

        $decoded = MiniImapClient::decodeMailboxName($name);

        return $decoded !== '' ? $decoded : $name;
    }

    /** Encodes a UTF-8 folder name into modified UTF-7 for the server. */
    public static function encodeFolderName(string $name): string
    {
        return MiniImapClient::encodeMailboxName($name);
    }

    public function folderDelimiter(): string
    {
        if ($this->folderCache === null) {
            $this->listFolders();
        }

        return $this->delimiter;
    }

    public function createFolder(string $name): bool
    {
        if ($this->stream === null) {
            throw new \RuntimeException(\App\Support\Lang::t('x.no_imap_connection', 'No IMAP connection.'));
        }
        $ok = @imap_createmailbox($this->stream, $this->serverSpec . self::encodeFolderName($name));
        $this->folderCache = null;

        return (bool) $ok;
    }

    public function folderExists(string $name): bool
    {
        foreach ($this->listFolders() as $folder) {
            if (strcasecmp($folder, $name) === 0) {
                return true;
            }
        }

        return false;
    }

    public function searchUids(string $criteria, int $limit = 0): array
    {
        if ($this->stream === null) {
            throw new \RuntimeException(\App\Support\Lang::t('x.no_imap_connection', 'No IMAP connection.'));
        }

        imap_errors(); // Clear previous errors
        $uids = @imap_search($this->stream, $criteria, SE_UID);

        // false means "no matches" or an error. Never search with "ALL" instead: a
        // caller with a narrow criterion (e.g. for deleting) would otherwise get every
        // message.
        if ($uids === false) {
            $error = imap_last_error();
            if ($error !== false) {
                \App\Support\Logger::warning('log.imap_search_failed', ['error' => $error, 'criteria' => $criteria]);
            }
        }

        if (!is_array($uids)) {
            return [];
        }
        $uids = array_values(array_map('intval', $uids));
        rsort($uids); // Newest first

        if ($limit > 0 && count($uids) > $limit) {
            $uids = array_slice($uids, 0, $limit);
        }

        return $uids;
    }

    public function fetchHeader(int $uid): array
    {
        if ($this->stream === null) {
            throw new \RuntimeException(\App\Support\Lang::t('x.no_imap_connection', 'No IMAP connection.'));
        }

        $raw = @imap_fetchheader($this->stream, $uid, FT_UID);
        if ($raw === false) {
            return [];
        }

        return \App\Imap\HeaderParser::parse($raw, $uid);
    }

    public function fetchBody(int $uid, int $maxBytes = 100000): array
    {
        if ($this->stream === null) {
            throw new \RuntimeException(\App\Support\Lang::t('x.no_imap_connection', 'No IMAP connection.'));
        }

        $result = [
            'plain'            => '',
            'html'             => '',
            'has_text'         => false,
            'has_html'         => false,
            'charset'          => 'UTF-8',
            'attachment_count' => 0,
            'encrypted'        => false,
            'size'             => 0,
        ];

        $structure = @imap_fetchstructure($this->stream, $uid, FT_UID);
        if ($structure === false) {
            return $result;
        }

        $plain = null;
        $html = null;
        $attachments = 0;
        $isMultipart = (int) ($structure->type ?? 0) === 1;

        // With multipart the parts are called "1", "2", …, otherwise the body is "1".
        $this->walkStructure($structure, $isMultipart ? '' : '1', $plain, $html, $attachments);
        $result['attachment_count'] = $attachments;
        $result['encrypted'] = $isMultipart
            ? strtoupper((string) ($structure->subtype ?? '')) === 'ENCRYPTED'
            : str_contains(strtoupper((string) ($structure->subtype ?? '')), 'PKCS7-MIME');

        foreach (['plain' => $plain, 'html' => $html] as $key => $part) {
            if ($part === null) {
                continue;
            }
            $raw = @imap_fetchbody($this->stream, $uid, $part['section'], FT_UID | FT_PEEK);
            if (is_string($raw)) {
                $result[$key] = substr($this->decodePart($raw, $part['encoding'], $part['charset']), 0, $maxBytes);
                if ($part['charset'] !== '') {
                    $result['charset'] = $part['charset'];
                }
            }
        }
        $result['has_text'] = trim($result['plain']) !== '';
        $result['has_html'] = trim($result['html']) !== '';
        $result['size'] = strlen($result['plain']);

        return $result;
    }

    public function fetchSource(int $uid, int $maxBytes = 512000): string
    {
        // ext-imap cannot fetch partially, so check the size first.
        $size = (int) ($this->overview($uid)['size'] ?? 0);
        if ($this->stream === null || $size <= 0 || $size > $maxBytes) {
            return '';
        }
        $raw = @imap_fetchbody($this->stream, $uid, '', FT_UID | FT_PEEK);

        return is_string($raw) ? $raw : '';
    }

    /**
     * Fetches the raw data of the message including metadata, so that it can later
     * be appended again unchanged (apart from the subject).
     */
    public function fetchRaw(int $uid): array
    {
        $empty = ['raw' => '', 'internaldate' => null, 'seen' => false, 'message_id' => ''];
        if ($this->stream === null) {
            return $empty;
        }

        $headers = @imap_fetchheader($this->stream, $uid, FT_UID);
        if ($headers === false) {
            return $empty;
        }

        // Section "" is the complete message including headers.
        $raw = @imap_fetchbody($this->stream, $uid, '', FT_UID | FT_PEEK);
        if (!is_string($raw) || $raw === '') {
            return $empty;
        }

        $overview = $this->overview($uid);
        $timestamp = $this->fetchInternalDate($uid);
        // imap_append() requires exactly this format for the INTERNALDATE.
        $internalDate = $timestamp !== null ? date('d-M-Y H:i:s O', $timestamp) : null;
        $seen = (bool) ($overview['seen'] ?? false);

        $messageId = '';
        if (preg_match('/^Message-ID:\s*(.+)$/mi', $headers, $m) === 1) {
            $messageId = trim($m[1]);
        }

        return [
            'raw'          => $raw,
            'internaldate' => $internalDate,
            'seen'         => $seen,
            'message_id'   => $messageId,
        ];
    }

    public function moveMessage(int $uid, string $folder): bool
    {
        if ($this->stream === null) {
            throw new \RuntimeException(\App\Support\Lang::t('x.no_imap_connection', 'No IMAP connection.'));
        }

        // Important: without the server prefix. The server knows itself; a
        // "{host:port/imap/ssl}" prefix would make it assume a folder on a foreign host
        // and let the move fail.
        $target = self::encodeFolderName($folder);
        $ok = @imap_mail_move($this->stream, (string) $uid, $target, CP_UID);
        if (!$ok) {
            return false;
        }

        // Without expunge the moved message stays in the source folder as \Deleted.
        // ext-imap has no UID EXPUNGE; therefore other messages already marked before
        // are protected (see expungeKeepingOthers()).
        $this->expungeKeepingOthers([$uid]);

        return true;
    }

    public function deleteMessages(array $uids): int
    {
        if ($this->stream === null || $uids === []) {
            return 0;
        }

        $ids = array_values(array_unique(array_filter(array_map('intval', $uids), static fn (int $u): bool => $u > 0)));
        if ($ids === []) {
            return 0;
        }

        $list = implode(',', $ids);
        $deleted = @imap_delete($this->stream, $list, FT_UID);
        if ($deleted === false) {
            return 0;
        }

        // Permanently remove only the messages just marked; other mails possibly already
        // marked as \Deleted are kept.
        $this->expungeKeepingOthers($ids);

        return count($ids);
    }

    /**
     * Runs EXPUNGE without losing other messages already marked as \Deleted.
     * ext-imap offers no UID EXPUNGE, so such messages are temporarily undeleted
     * beforehand and marked again afterwards. In case of an error nothing is touched.
     *
     * @param array<int,int> $keepUids UIDs to be removed permanently
     *                                (they are already \Deleted at this point)
     */
    private function expungeKeepingOthers(array $keepUids): void
    {
        if ($this->stream === null) {
            return;
        }

        // A single search instead of querying the flags per message.
        imap_errors(); // Clear previous errors
        $deleted = @imap_search($this->stream, 'DELETED', SE_UID);
        if ($deleted === false) {
            // false means "no matches" or an error. In case of an error it is unknown what
            // an EXPUNGE would take with it: then it is not done.
            $error = imap_last_error();
            if ($error !== false) {
                \App\Support\Logger::warning('log.imap_search_failed', ['error' => $error, 'criteria' => 'DELETED']);

                return;
            }
            $deleted = [];
        }
        $others = array_values(array_diff(array_map('intval', $deleted), $keepUids));

        foreach ($others as $other) {
            @imap_clearflag_full($this->stream, (string) $other, '\\Deleted', ST_UID);
        }

        @imap_expunge($this->stream);

        foreach ($others as $other) {
            @imap_setflag_full($this->stream, (string) $other, '\\Deleted', ST_UID);
        }
    }

    public function appendMessage(string $folder, string $rawMessage, array $flags = [], ?string $internalDate = null): bool
    {
        if ($this->stream === null) {
            throw new \RuntimeException(\App\Support\Lang::t('x.no_imap_connection', 'No IMAP connection.'));
        }

        $options = implode(' ', $flags);
        // append too needs the server specification as a prefix, so that c-client
        // resolves the folder on the real server and not locally (see selectFolder).
        $ok = @imap_append(
            $this->stream,
            $this->serverSpec . self::encodeFolderName($folder),
            $rawMessage,
            $options !== '' ? $options : null,
            $internalDate
        );

        return (bool) $ok;
    }

    public function fetchFlags(int $uid): array
    {
        if ($this->stream === null) {
            return [];
        }

        // ext-imap has no function of its own for flags: the overview
        // (imap_fetch_overview) returns a separate 0/1 field per flag.
        $overview = $this->overview($uid);
        $flags = [];
        foreach (['seen' => '\\Seen', 'answered' => '\\Answered', 'flagged' => '\\Flagged', 'deleted' => '\\Deleted', 'draft' => '\\Draft'] as $field => $flag) {
            if (!empty($overview[$field])) {
                $flags[] = $flag;
            }
        }

        return $flags;
    }

    public function fetchInternalDate(int $uid): ?int
    {
        $timestamp = (int) ($this->overview($uid)['udate'] ?? 0);

        return $timestamp > 0 ? $timestamp : null;
    }

    /**
     * Overview data of a message. imap_fetch_overview() returns objects.
     *
     * @return array<string,mixed>
     */
    private function overview(int $uid): array
    {
        if ($this->stream === null) {
            return [];
        }
        $overview = @imap_fetch_overview($this->stream, (string) $uid, FT_UID);

        return is_array($overview) && isset($overview[0]) ? (array) $overview[0] : [];
    }

    public function setFlags(int $uid, array $flags): bool
    {
        if ($this->stream === null) {
            throw new \RuntimeException(\App\Support\Lang::t('x.no_imap_connection', 'No IMAP connection.'));
        }

        $current = $this->fetchFlags($uid);

        // Delete flags that have to be removed one by one.
        foreach ($current as $flag) {
            if (!in_array($flag, $flags, true)) {
                @imap_clearflag_full($this->stream, (string) $uid, $flag, ST_UID);
            }
        }
        // Set new flags one by one.
        foreach ($flags as $flag) {
            if (!in_array($flag, $current, true)) {
                @imap_setflag_full($this->stream, (string) $uid, $flag, ST_UID);
            }
        }

        return true;
    }

    public function countMessages(): int
    {
        if ($this->stream === null) {
            return 0;
        }
        $count = @imap_num_msg($this->stream);

        return is_int($count) ? $count : 0;
    }

    public function quota(): ?array
    {
        if ($this->stream === null) {
            return null;
        }

        $quota = @imap_get_quota($this->stream, 'INBOX');
        if (!is_array($quota)) {
            return null;
        }

        return [
            'used'  => (int) ($quota['used'] ?? 0),
            'limit' => (int) ($quota['limit'] ?? 0),
        ];
    }

    /**
     * Looks for the text and HTML part in the MIME structure.
     *
     * @param array{section:string,encoding:int,charset:string}|null $plain
     * @param array{section:string,encoding:int,charset:string}|null $html
     */
    private function walkStructure(
        object $part,
        string $section,
        ?array &$plain,
        ?array &$html,
        int &$attachments
    ): void {
        $type = (int) ($part->type ?? 0);
        $subtype = strtoupper((string) ($part->subtype ?? ''));

        if ($type === 1) { // multipart
            foreach ($part->parts ?? [] as $index => $child) {
                $childSection = ($section === '' ? '' : $section . '.') . ($index + 1);
                $this->walkStructure($child, $childSection, $plain, $html, $attachments);
            }

            return;
        }

        $isAttachment = strtoupper((string) ($part->disposition ?? '')) === 'ATTACHMENT';
        if ($type === 0 && !$isAttachment && ($subtype === 'PLAIN' || $subtype === 'HTML')) {
            $charset = '';
            foreach ((array) ($part->parameters ?? []) as $parameter) {
                if (strtoupper((string) ($parameter->attribute ?? '')) === 'CHARSET') {
                    $charset = (string) $parameter->value;
                }
            }
            $found = ['section' => $section, 'encoding' => (int) ($part->encoding ?? 0), 'charset' => $charset];
            if ($subtype === 'PLAIN') {
                $plain ??= $found;
            } else {
                $html ??= $found;
            }

            return;
        }

        $attachments++;
    }

    /** @param int $encoding transfer encoding according to imap_fetchstructure(): 3 = Base64, 4 = Quoted-Printable */
    private function decodePart(string $raw, int $encoding, string $charset): string
    {
        $text = match ($encoding) {
            3       => (string) base64_decode($raw, false),
            4       => quoted_printable_decode($raw),
            default => $raw,
        };

        $charset = strtoupper(trim($charset));
        if ($charset !== '' && $charset !== 'UTF-8' && $charset !== 'US-ASCII') {
            try {
                return mb_convert_encoding($text, 'UTF-8', $charset);
            } catch (\ValueError) {
                // unknown character set: clean up below
            }
        }

        return mb_check_encoding($text, 'UTF-8') ? $text : mb_convert_encoding($text, 'UTF-8', 'Windows-1252');
    }

    /** @param array<int,string> $folders */
    private function detectDelimiter(array $folders): string
    {
        foreach ($folders as $folder) {
            if (str_contains($folder, '.')) {
                return '.';
            }
            if (str_contains($folder, '/')) {
                return '/';
            }
        }

        return '.';
    }
}
