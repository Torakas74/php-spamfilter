<?php

declare(strict_types=1);

namespace App\Imap;

use App\Support\Logger;

/**
 * Pure PHP IMAP driver for servers without ext-imap (especially PHP 8.4+).
 *
 * Needs no third-party library: protocol through MiniImapClient, MIME through
 * MimeParser. Reading uses BODY.PEEK only, so the read status stays unchanged.
 */
final class PureDriver implements ImapDriver
{
    /** No more than this is loaded for rating (large attachments). */
    private const MAX_BODY_FETCH = 2097152;

    private ?MiniImapClient $client = null;
    private string $selectedFolder = '';
    /** @var array<int,string>|null */
    private ?array $folderCache = null;

    public function __construct(private readonly int $timeout = 15)
    {
    }

    public function connect(ImapConfig $config): void
    {
        $client = new MiniImapClient($this->timeout);
        $client->connect(
            $config->host,
            $config->port,
            $config->encryption,
            $config->validateCert,
            $config->username,
            $config->password
        );
        $this->client = $client;
    }

    public function close(): void
    {
        $this->client?->close();
        $this->client = null;
        $this->folderCache = null;
        $this->selectedFolder = '';
    }

    public function isConnected(): bool
    {
        return $this->client !== null;
    }

    public function selectFolder(string $folder): void
    {
        $folder = trim($folder) !== '' ? $folder : 'INBOX';
        $this->selectedFolder = '';
        $this->client()->selectFolder($folder);
        $this->selectedFolder = $folder;
    }

    /** Name of the currently selected folder (for diagnostics/tests). */
    public function selectedFolder(): string
    {
        return $this->selectedFolder;
    }

    public function uidValidity(): ?int
    {
        return $this->client()->uidValidity();
    }

    public function listFolders(): array
    {
        return $this->folderCache ??= $this->client()->listFolders();
    }

    public function folderDelimiter(): string
    {
        $this->listFolders();

        return $this->client()->delimiter();
    }

    public function createFolder(string $name): bool
    {
        $this->folderCache = null;

        return $this->client()->createFolder($name);
    }

    public function folderExists(string $name): bool
    {
        // Via the folder list: a SELECT would change the selected folder.
        foreach ($this->listFolders() as $folder) {
            if (strcasecmp($folder, $name) === 0) {
                return true;
            }
        }

        return false;
    }

    public function searchUids(string $criteria, int $limit = 0): array
    {
        $uids = [];
        foreach ($this->selected()->run('UID SEARCH ' . $criteria) as $response) {
            if (preg_match('/^\*\s+SEARCH\b(.*)$/i', $response['line'], $m) === 1) {
                foreach (preg_split('/\s+/', trim($m[1]), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $uid) {
                    $uids[] = (int) $uid;
                }
            }
        }
        rsort($uids, SORT_NUMERIC); // newest first, like the NativeDriver

        return $limit > 0 ? array_slice($uids, 0, $limit) : $uids;
    }

    public function fetchHeader(int $uid): array
    {
        $raw = $this->fetch($uid, 'BODY.PEEK[HEADER]')['literal'] ?? '';

        return $raw !== '' ? HeaderParser::parse($raw, $uid) : [];
    }

    public function fetchBody(int $uid, int $maxBytes = 100000): array
    {
        $raw = $this->fetch($uid, 'BODY.PEEK[]<0.' . self::MAX_BODY_FETCH . '>')['literal'] ?? '';
        $parsed = MimeParser::parse($raw);
        $plain = substr($parsed['plain'], 0, $maxBytes);
        $html = substr($parsed['html'], 0, $maxBytes);

        return [
            'plain'            => $plain,
            'html'             => $html,
            'has_text'         => trim($plain) !== '',
            'has_html'         => trim($html) !== '',
            'charset'          => $parsed['charset'],
            'attachment_count' => $parsed['attachments'],
            'encrypted'        => $parsed['encrypted'],
            'size'             => strlen($plain),
        ];
    }

    public function fetchSource(int $uid, int $maxBytes = 512000): string
    {
        return $this->fetch($uid, 'BODY.PEEK[]<0.' . $maxBytes . '>')['literal'] ?? '';
    }

    public function fetchRaw(int $uid): array
    {
        $data = $this->fetch($uid, 'FLAGS INTERNALDATE BODY.PEEK[]');
        $raw = $data['literal'] ?? '';
        if ($data === null || $raw === '') {
            return ['raw' => '', 'internaldate' => null, 'seen' => false, 'message_id' => ''];
        }

        $header = HeaderParser::parse($raw, $uid);

        return [
            'raw'          => $raw,
            'internaldate' => $data['internaldate'],
            'seen'         => in_array('\Seen', $data['flags'], true),
            'message_id'   => (string) ($header['message_id'] ?? ''),
        ];
    }

    public function fetchFlags(int $uid): array
    {
        return $this->fetch($uid, 'FLAGS')['flags'] ?? [];
    }

    public function fetchInternalDate(int $uid): ?int
    {
        $date = $this->fetch($uid, 'INTERNALDATE')['internaldate'] ?? null;
        $timestamp = $date !== null ? strtotime($date) : false;

        return $timestamp !== false ? $timestamp : null;
    }

    public function setFlags(int $uid, array $flags): bool
    {
        // Only the server assigns \Recent.
        $flags = array_values(array_diff($flags, ['\Recent']));
        $this->selected()->run('UID STORE ' . $uid . ' FLAGS.SILENT (' . implode(' ', $flags) . ')');

        return true;
    }

    public function moveMessage(int $uid, string $folder): bool
    {
        $client = $this->selected();
        $target = $client->quote(MiniImapClient::encodeMailboxName($folder));

        try {
            if ($client->hasCapability('MOVE')) {
                if ($this->fetch($uid, 'FLAGS') === null) {
                    return false;
                }
                $client->run('UID MOVE ' . $uid . ' ' . $target);
            } else {
                if ($this->fetch($uid, 'FLAGS') === null) {
                    return false;
                }
                $client->run('UID COPY ' . $uid . ' ' . $target);
                $this->deleteMessages([$uid]);
            }

            return true;
        } catch (\RuntimeException $e) {
            Logger::warning('log.imap_move_failed', ['error' => $e->getMessage(), 'uid' => $uid, 'folder' => $folder]);

            return false;
        }
    }

    public function deleteMessages(array $uids): int
    {
        $ids = array_values(array_unique(array_filter(array_map('intval', $uids), static fn (int $u): bool => $u > 0)));
        if ($ids === []) {
            return 0;
        }

        $client = $this->selected();
        try {
            // Count only those that actually exist.
            $ids = array_values(array_intersect($this->searchUids('UID ' . implode(',', $ids)), $ids));
            if ($ids === []) {
                return 0;
            }
            $set = implode(',', $ids);
            $client->run('UID STORE ' . $set . ' +FLAGS.SILENT (\Deleted)');

            if ($client->hasCapability('UIDPLUS')) {
                $client->run('UID EXPUNGE ' . $set);
            } else {
                // Protect other mails already marked as deleted.
                $others = array_values(array_diff($this->searchUids('DELETED'), $ids));
                if ($others !== []) {
                    $client->run('UID STORE ' . implode(',', $others) . ' -FLAGS.SILENT (\Deleted)');
                }
                $client->run('EXPUNGE');
                if ($others !== []) {
                    $client->run('UID STORE ' . implode(',', $others) . ' +FLAGS.SILENT (\Deleted)');
                }
            }

            return count($ids);
        } catch (\RuntimeException $e) {
            Logger::warning('log.imap_delete_failed', ['error' => $e->getMessage()]);

            return 0;
        }
    }

    public function appendMessage(string $folder, string $rawMessage, array $flags = [], ?string $internalDate = null): bool
    {
        $client = $this->client();
        // IMAP requires CRLF.
        $rawMessage = preg_replace('/(?<!\r)\n/', "\r\n", $rawMessage) ?? $rawMessage;
        $command = 'APPEND ' . $client->quote(MiniImapClient::encodeMailboxName($folder))
            . ' (' . implode(' ', array_diff($flags, ['\Recent'])) . ')'
            . ($internalDate !== null ? ' "' . str_replace('"', '', $internalDate) . '"' : '')
            . ' {' . strlen($rawMessage) . '}';

        try {
            $client->run($command, $rawMessage);

            return true;
        } catch (\RuntimeException $e) {
            Logger::warning('log.imap_append_failed', ['error' => $e->getMessage(), 'folder' => $folder]);

            return false;
        }
    }

    public function countMessages(): int
    {
        return count($this->searchUids('ALL'));
    }

    public function quota(): ?array
    {
        try {
            foreach ($this->client()->run('GETQUOTAROOT INBOX') as $response) {
                if (preg_match('/^\*\s+QUOTA\s+.*\(STORAGE\s+(\d+)\s+(\d+)\)/i', $response['line'], $m) === 1) {
                    return ['used' => (int) $m[1], 'limit' => (int) $m[2]];
                }
            }
        } catch (\RuntimeException) {
            // Server without QUOTA
        }

        return null;
    }

    /**
     * UID FETCH of a single message.
     *
     * @return array{flags:array<int,string>,internaldate:?string,literal?:string}|null
     */
    private function fetch(int $uid, string $items): ?array
    {
        foreach ($this->selected()->run('UID FETCH ' . $uid . ' (UID ' . $items . ')') as $response) {
            $line = $response['line'];
            if (preg_match('/^\*\s+\d+\s+FETCH\b/i', $line) !== 1 || preg_match('/\bUID\s+' . $uid . '\b/i', $line) !== 1) {
                continue;
            }
            $data = ['flags' => [], 'internaldate' => null];
            if (preg_match('/\bFLAGS\s+\(([^)]*)\)/i', $line, $m) === 1) {
                $data['flags'] = preg_split('/\s+/', trim($m[1]), -1, PREG_SPLIT_NO_EMPTY) ?: [];
            }
            if (preg_match('/\bINTERNALDATE\s+"([^"]+)"/i', $line, $m) === 1) {
                $data['internaldate'] = $m[1];
            }
            if ($response['literals'] !== []) {
                $data['literal'] = $response['literals'][0];
            }

            return $data;
        }

        return null;
    }

    private function client(): MiniImapClient
    {
        return $this->client ?? throw new \RuntimeException(\App\Support\Lang::t('x.no_imap_connection', 'No IMAP connection.'));
    }

    /** Like client(), but requires a successfully selected folder. */
    private function selected(): MiniImapClient
    {
        if ($this->selectedFolder === '') {
            throw new \RuntimeException(\App\Support\Lang::t('x.no_imap_folder_selected', 'No IMAP folder selected.'));
        }

        return $this->client();
    }
}
