<?php

declare(strict_types=1);

namespace App\Imap;

/**
 * Driver interface for IMAP.
 *
 * Two implementations:
 *  - NativeDriver: based on the PHP extension ext-imap (in core up to PHP 8.3)
 *  - PureDriver:   pure PHP (own socket client) for when ext-imap is only
 *                  available via PECL or missing on PHP 8.4/8.5.
 */
interface ImapDriver
{
    /** Establishes the connection. Throws on errors. */
    public function connect(ImapConfig $config): void;

    public function close(): void;

    public function isConnected(): bool;

    /** Select a folder (for all further operations). */
    public function selectFolder(string $folder): void;

    /** UIDVALIDITY of the selected folder, or null if unknown. */
    public function uidValidity(): ?int;

    /**
     * All folders of the server.
     *
     * @return array<int,string> folder names without the server prefix
     */
    public function listFolders(): array;

    public function folderDelimiter(): string;

    public function createFolder(string $name): bool;

    public function folderExists(string $name): bool;

    /**
     * Search for UIDs. Criteria such as "ALL", "UNSEEN", "UID 12:*", "SINCE 1-Jan-2026".
     *
     * @return array<int,int>
     */
    public function searchUids(string $criteria, int $limit = 0): array;

    /**
     * Headers of a message (without changing the read status).
     *
     * @return array<string,mixed>
     */
    public function fetchHeader(int $uid): array;

    /**
     * Text part of a message (without changing the read status).
     *
     * @return array<string,mixed>
     */
    public function fetchBody(int $uid, int $maxBytes = 100000): array;

    /**
     * Raw data of a message (headers and body) plus the metadata needed to append
     * it again unchanged.
     *
     * @return array{raw:string,internaldate:?string,seen:bool,message_id:string}
     */
    public function fetchRaw(int $uid): array;

    /**
     * Unchanged message for the rule check, without marking it as read.
     * Empty if it is larger than $maxBytes and the driver cannot fetch partially.
     */
    public function fetchSource(int $uid, int $maxBytes = 512000): string;

    /** Time of receipt on the server (INTERNALDATE), or null if unknown. */
    public function fetchInternalDate(int $uid): ?int;

    public function moveMessage(int $uid, string $folder): bool;

    /**
     * @param array<int,int> $uids
     */
    public function deleteMessages(array $uids): int;

    /**
     * Appends a message to a folder (APPEND).
     *
     * @param array<int,string> $flags         e.g. ['\Seen']
     * @param string|null      $internalDate  e.g. "17-Jul-1996 02:44:25 -0700"
     */
    public function appendMessage(string $folder, string $rawMessage, array $flags = [], ?string $internalDate = null): bool;

    public function countMessages(): int;

    /**
     * Reads the flags set on a message (e.g. ['\Seen', '\Answered']).
     *
     * @return array<int,string>
     */
    public function fetchFlags(int $uid): array;

    /**
     * Sets the flags of a message completely (replaces the previous ones).
     *
     * @param array<int,string> $flags e.g. ['\Seen', '\Flagged']
     */
    public function setFlags(int $uid, array $flags): bool;

    /** @return array{used:int,limit:int}|null */
    public function quota(): ?array;
}
