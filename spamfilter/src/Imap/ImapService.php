<?php

declare(strict_types=1);

namespace App\Imap;

use App\Config\Platform;
use App\Config\Settings;
use App\Security\Crypto;

/**
 * Domain-level IMAP interface. Wraps the concrete driver so that spam detection
 * works independently of the host's PHP version.
 */
final class ImapService
{
    private ?ImapDriver $driver = null;

    public function __construct(?ImapDriver $driver = null)
    {
        $this->driver = $driver ?? self::defaultDriver();
    }

    public static function defaultDriver(): ImapDriver
    {
        $prefer = Settings::getString('imap.driver', '');
        if ($prefer === 'native' && NativeDriver::isAvailable()) {
            return new NativeDriver();
        }
        if ($prefer === 'pure') {
            return new PureDriver();
        }

        return Platform::cap('imap_driver') === 'native'
            ? new NativeDriver()
            : new PureDriver();
    }

    /** 'native' or 'pure': the driver actually running according to setting and environment. */
    public static function effectiveDriverName(): string
    {
        return self::defaultDriver() instanceof NativeDriver ? 'native' : 'pure';
    }

    /**
     * Creates a service for a mailbox row.
     *
     * @param array<string,mixed> $mailbox
     */
    public static function forMailbox(array $mailbox): self
    {
        $password = Crypto::tryDecrypt((string) ($mailbox['imap_password_enc'] ?? ''), 'imap:' . (int) ($mailbox['id'] ?? 0));
        if ($password === null) {
            throw new \RuntimeException(\App\Support\Lang::t('x.the_imap_password_could_not_be_decrypted_has', 'The IMAP password could not be decrypted (has the key changed?).'));
        }

        $blocked = \App\Security\HostGuard::check((string) ($mailbox['imap_host'] ?? ''), (int) ($mailbox['imap_port'] ?? 993), 'imap');
        if ($blocked !== null) {
            throw new \RuntimeException($blocked);
        }

        $config = ImapConfig::fromRow($mailbox, $password);
        $service = new self();
        $mailboxId = (int) ($mailbox['id'] ?? 0);
        try {
            $service->connect($config);
        } catch (\Throwable $e) {
            \App\Support\MailboxErrors::record($mailboxId, \App\Support\MailboxErrors::LOGIN, $e->getMessage());
            throw $e;
        }
        if (!empty($mailbox['login_failed_at'])) {
            \App\Support\MailboxErrors::clear($mailboxId, \App\Support\MailboxErrors::LOGIN);
        }

        return $service;
    }

    public function connect(ImapConfig $config): void
    {
        \App\Support\Logger::debug('log.imap_connecting', ['host' => $config->host, 'user' => $config->username]);
        $this->driver?->close();
        try {
            $this->driver->connect($config);
            \App\Support\Logger::debug('log.imap_connected');
        } catch (\Throwable $e) {
            \App\Support\Logger::error('log.imap_connect_failed', ['error' => $e->getMessage(), 'host' => $config->host]);
            throw $e;
        }
    }

    public function driver(): ImapDriver
    {
        if ($this->driver === null) {
            throw new \RuntimeException(\App\Support\Lang::t('x.no_imap_driver_set', 'No IMAP driver set.'));
        }

        return $this->driver;
    }

    /** @return array<int,string> */
    public function listFolders(): array
    {
        return $this->driver()->listFolders();
    }

    public function folderDelimiter(): string
    {
        if ($this->driver === null) {
            \App\Support\Logger::error('log.imap_no_driver');
            return '.';
        }
        try {
            return $this->driver->folderDelimiter();
        } catch (\Throwable $e) {
            \App\Support\Logger::error('log.imap_delimiter_failed', ['error' => $e->getMessage()]);
            return '.';
        }
    }

    /**
     * Folder list for display and for the select boxes in the mailbox management.
     *
     * @param array<int,string> $folders raw list (listFolders())
     * @param string $delimiter folder delimiter according to the server (or '')
     * @return array{folders:array<int,string>,delimiter:string,hints:array<string,string>}
     */
    public static function folderOverview(array $folders, string $delimiter = ''): array
    {
        if ($delimiter === '') {
            $delimiter = self::folderDelimiterOf($folders);
        }
        $hints = self::folderHints($folders, $delimiter);

        return [
            'folders'   => array_values($folders),
            'delimiter' => $delimiter,
            'hints'     => $hints,
        ];
    }

    /**
     * Guesses from typical names which folder is meant for inbox, spam and
     * quarantine. The keywords are deliberately chosen cautiously (clear cases
     * only) so that nothing is prefilled wrongly.
     *
     * @param array<int,string> $folders
     * @return array<string,string> role => folder name (only if unambiguous)
     */
    public static function folderHints(array $folders, string $delimiter = ''): array
    {
        $roles = [
            'inbox'      => ['inbox', 'posteingang'],
            'spam'       => ['spam', 'junk', 'bulk', 'werbung', 'unerwünscht', 'unerwuenscht', 'spamverdacht'],
            'quarantine' => ['quarantäne', 'quarantaene', 'quarantine'],
        ];

        $hints = [];
        foreach ($roles as $role => $keywords) {
            $matches = [];
            foreach ($folders as $folder) {
                $leaf = self::folderLeaf($folder, $delimiter);
                $lower = mb_strtolower($leaf);
                foreach ($keywords as $keyword) {
                    if ($lower === $keyword || str_starts_with($lower, $keyword)) {
                        $matches[] = $folder;
                        break;
                    }
                }
            }
            // Only a unique match counts as a suggestion.
            if (count($matches) === 1) {
                $hints[$role] = $matches[0];
            }
        }

        return $hints;
    }

    /**
     * Derive the folder delimiter from the names (dot or slash; default "." as on
     * most servers).
     *
     * @param array<int,string> $folders
     */
    public static function folderDelimiterOf(array $folders): string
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

    /** Last section of a folder name ("INBOX.Spam" → "Spam"). */
    public static function folderLeaf(string $folder, string $delimiter = ''): string
    {
        $delimiters = $delimiter !== '' ? [$delimiter] : ['.', '/'];
        $leaf = $folder;
        foreach ($delimiters as $candidate) {
            $pos = strrpos($leaf, $candidate);
            if ($pos !== false) {
                $leaf = substr($leaf, $pos + strlen($candidate));
            }
        }

        return $leaf;
    }

    /**
     * Checks whether a folder name occurs in the server list (IMAP names are
     * case-insensitive, except that "INBOX" is written in capitals).
     *
     * @param array<int,string> $folders
     */
    public static function folderListed(string $name, array $folders): bool
    {
        $name = trim($name);
        if ($name === '') {
            return false;
        }
        foreach ($folders as $folder) {
            if (strcasecmp($folder, $name) === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Matches the chosen folders against the server and reports deviations.
     *
     * @param array<string,string> $choices role => entered folder name
     * @param array<int,string> $folders folder list according to the server
     * @return array<int,string> warnings (empty = everything fits)
     */
    public static function folderWarnings(array $choices, array $folders): array
    {
        if ($folders === []) {
            return [];
        }
        $labels = [
            'inbox'      => \App\Support\Lang::t('x.inbox_label', 'Inbox'),
            'spam'       => \App\Support\Lang::t('x.spam_folder', 'Spam folder'),
            'quarantine' => \App\Support\Lang::t('x.quarantine_folder', 'Quarantine folder'),
        ];
        $warnings = [];
        foreach ($choices as $role => $name) {
            $name = trim($name);
            if ($name === '' || self::folderListed($name, $folders)) {
                continue;
            }
            $warnings[] = sprintf(\App\Support\Lang::t('x.does_not_exist_on_the_server', '%s “%s” does not exist on the server.'), $labels[$role] ?? $role, $name);
        }

        return $warnings;
    }

    public function folderExists(string $name): bool
    {
        return $this->driver()->folderExists($name);
    }

    /** Creates the folder if it is missing. */
    public function ensureFolder(string $name): bool
    {
        if ($name === '') {
            return false;
        }
        if ($this->folderExists($name)) {
            return true;
        }

        return $this->driver()->createFolder($name);
    }

    public function selectFolder(string $folder): void
    {
        $this->driver()->selectFolder($folder);
    }

    /**
     * New messages since the last processed UID.
     *
     * Sorted ascending, at most $limit UIDs greater than $lastUid.
     *
     * @return array<int,int>
     */
    public function uidsSince(int $lastUid, int $limit = 500): array
    {
        if ($limit <= 0) {
            $limit = 500;
        }

        // Deliberately search without a limit in the driver: the drivers sort
        // differently, and a result cut off there would skip older messages for good.
        // Besides, imap_search() knows no UID ranges.
        $result = [];
        foreach ($this->driver()->searchUids('ALL', 0) as $uid) {
            $uid = (int) $uid;
            if ($uid > $lastUid) {
                $result[] = $uid;
            }
        }
        $result = array_values(array_unique($result));
        sort($result, SORT_NUMERIC);

        // The oldest first: the rest follows in the next run.
        return array_slice($result, 0, $limit);
    }

    public function uidValidity(): ?int
    {
        return $this->driver()->uidValidity();
    }

    public function fetchInternalDate(int $uid): ?int
    {
        return $this->driver()->fetchInternalDate($uid);
    }

    /**
     * @return array<int,int>
     */
    public function searchUids(string $criteria, int $limit = 200): array
    {
        return $this->driver()->searchUids($criteria, $limit);
    }

    /**
     * Fetches headers and text and normalises them.
     */
    /** @param bool $withSource also load the unchanged message (for spam rating) */
    public function fetch(int $uid, int $maxBytes = 100000, bool $withSource = false): NormalizedMessage
    {
        $header = $this->driver()->fetchHeader($uid);
        $body = $this->driver()->fetchBody($uid, $maxBytes);
        if ($withSource) {
            $body['raw'] = $this->driver()->fetchSource($uid);
        }

        return MessageNormalizer::normalize($header, $body);
    }

    /**
     * Fetches the HTML body of a message.
     */
    public function getRawHtmlBody(int $uid, int $maxBytes = 200000): string
    {
        $body = $this->driver()->fetchBody($uid, $maxBytes);
        return (string) ($body['html'] ?? '');
    }

    public function move(int $uid, string $folder): bool
    {
        return $this->driver()->moveMessage($uid, $folder);
    }

    /**
     * Raw data of a message including metadata.
     *
     * @return array{raw:string,internaldate:?string,seen:bool,message_id:string}
     */
    public function fetchRaw(int $uid): array
    {
        return $this->driver()->fetchRaw($uid);
    }

    /**
     * @param array<int,string> $flags
     */
    public function append(string $folder, string $rawMessage, array $flags = [], ?string $internalDate = null): bool
    {
        return $this->driver()->appendMessage($folder, $rawMessage, $flags, $internalDate);
    }

    /**
     * Looks up the UID for a Message-ID (to track a newly appended message).
     */
    public function findUidByMessageId(string $messageId): ?int
    {
        if ($messageId === '') {
            return null;
        }

        // imap_search() has no HEADER criterion, so the headers of the newest messages
        // are compared.
        $uids = $this->driver()->searchUids('ALL', 0);
        rsort($uids, SORT_NUMERIC);
        foreach (array_slice($uids, 0, 50) as $uid) {
            $header = $this->driver()->fetchHeader((int) $uid);
            if (trim((string) ($header['message_id'] ?? '')) === trim($messageId)) {
                return (int) $uid;
            }
        }

        return null;
    }

    /**
     * @param array<int,int> $uids
     */
    public function delete(array $uids): int
    {
        return $this->driver()->deleteMessages($uids);
    }

    /**
     * Sets the flags of a message (e.g. \Seen, \Flagged).
     *
     * @param array<int,string> $flags
     */
    public function setFlags(int $uid, array $flags): bool
    {
        return $this->driver()->setFlags($uid, $flags);
    }

    /**
     * @return array<int,string>
     */
    public function fetchFlags(int $uid): array
    {
        return $this->driver()->fetchFlags($uid);
    }

    public function count(): int
    {
        return $this->driver()->countMessages();
    }

    /** @return array{used:int,limit:int}|null */
    public function quota(): ?array
    {
        return $this->driver()->quota();
    }

    public function close(): void
    {
        $this->driver?->close();
        $this->driver = null;
    }
}
