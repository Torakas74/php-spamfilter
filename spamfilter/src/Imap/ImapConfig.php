<?php

declare(strict_types=1);

namespace App\Imap;

/**
 * Access data of an IMAP/SMTP mailbox.
 */
final class ImapConfig
{
    public function __construct(
        public readonly string $host,
        public readonly int $port,
        public readonly string $username,
        public readonly string $password,
        public readonly string $encryption = 'ssl',
        public readonly bool $validateCert = true,
        public readonly int $timeout = 15,
        public readonly string $inboxFolder = 'INBOX',
    ) {
    }

    /** @param array<string,mixed> $row mailbox row from the database */
    public static function fromRow(array $row, string $password): self
    {
        return new self(
            (string) ($row['imap_host'] ?? ''),
            (int) ($row['imap_port'] ?? 993),
            (string) ($row['imap_username'] ?? ''),
            $password,
            (string) ($row['imap_encryption'] ?? 'ssl'),
            (bool) ($row['imap_validate_cert'] ?? true),
            15,
            (string) ($row['inbox_folder'] ?? 'INBOX'),
        );
    }
}
