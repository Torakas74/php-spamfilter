<?php

declare(strict_types=1);

namespace App\Imap;

/**
 * Result of the mail normalisation: text plus the structured details the
 * heuristics need (links, domains, authentication, preheader).
 */
final class NormalizedMessage
{
    /**
     * @param array<int,string> $links
     * @param array<int,string> $linkDomains
     * @param array<string,string|array<int,string>> $headers
     * @param string $rawHtml raw HTML (for SpamAssassin HTML rules)
     * @param string $rawBody raw body (for rawbody rules)
     * @param array<string,mixed> $mimeMeta MIME metadata (optional)
     * @param string $raw unchanged message (for SpamAssassin; empty if too large)
     */
    public function __construct(
        public readonly int $uid,
        public readonly string $subject,
        public readonly string $text,
        public readonly string $from,
        public readonly string $fromAddress,
        public readonly string $fromDomain,
        public readonly string $returnPathDomain,
        public readonly string $replyToDomain,
        public readonly string $date,
        public readonly ?int $sentAt,
        public readonly string $receivedSpf,
        public readonly string $authResults,
        public readonly string $xMailer,
        public readonly bool $hasTextPart,
        public readonly bool $hasHtmlPart,
        public readonly string $charset,
        public readonly ?string $preheader,
        public readonly array $links,
        public readonly array $linkDomains,
        public readonly int $attachmentCount,
        public readonly bool $encrypted,
        public readonly int $size,
        public readonly array $headers = [],
        public readonly string $rawHtml = '',
        public readonly string $rawBody = '',
        public readonly array $mimeMeta = [],
        public readonly string $raw = '',
    ) {
    }

    /** @return array<int,string> */
    public function linkHosts(): array
    {
        return $this->linkDomains;
    }

    /**
     * IP of the sending server from the Received header.
     *
     * The real envelope sender is not visible via IMAP; the first IP in the Received
     * header is the best available approximation.
     */
    public function senderIp(): string
    {
        $received = $this->headers['received'] ?? [];
        if (!is_array($received)) {
            $received = $received === '' ? [] : [(string) $received];
        }

        // The topmost Received lines often come from internal servers of the provider
        // (private addresses); the first public one is checked.
        foreach ($received as $entry) {
            preg_match_all('/\b\d{1,3}(?:\.\d{1,3}){3}\b/', (string) $entry, $m);
            foreach ($m[0] as $candidate) {
                if (filter_var($candidate, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false) {
                    return $candidate;
                }
            }
        }

        return '';
    }
}
