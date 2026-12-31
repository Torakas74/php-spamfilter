<?php

declare(strict_types=1);

namespace App\Spam;

use App\Imap\NormalizedMessage;
use App\Spam\SA\MessageContext;

/**
 * Evaluates what the provider's mail server recorded about SPF, DKIM and DMARC.
 */
final class SenderAuth
{
    /**
     * Is it proven that the mail really comes from the domain in From?
     * Only an Authentication-Results header that certainly comes from one's own
     * server counts. Without such a header: not proven.
     */
    public static function isProven(NormalizedMessage $message, string $authServId = ''): bool
    {
        if ($message->fromDomain === '') {
            return false;
        }
        $context = MessageContext::fromMessage($message);
        if (!$context->authResultsProven($authServId)) {
            return false;
        }

        return in_array(
            MessageContext::orgDomain($message->fromDomain),
            self::alignedDomains($context->authResults($authServId)),
            true
        );
    }

    /**
     * Organisational domains for which SPF, DKIM or DMARC passed.
     *
     * @return array<int,string>
     */
    public static function alignedDomains(string $authResults): array
    {
        // Comments and strings contain sender-supplied data and must not fake a result
        // of their own.
        $authResults = (string) preg_replace(['/"(?:\\\\.|[^"\\\\])*"/', '/\([^()]*\)/'], ['x', ' '], $authResults);

        $domains = [];
        foreach (explode(';', $authResults) as $result) {
            if (preg_match('/^\s*(?:spf|dkim|dmarc)=pass\b/i', $result) !== 1) {
                continue;
            }
            preg_match_all('/\b(?:d|header\.d|header\.i|header\.from|smtp\.mailfrom)=([^\s;]+)/i', $result, $m);
            foreach ($m[1] as $value) {
                $at = strrpos($value, '@');
                $domain = strtolower(trim($at === false ? $value : substr($value, $at + 1), '"<>'));
                if ($domain !== '') {
                    $domains[] = MessageContext::orgDomain($domain);
                }
            }
        }

        return array_values(array_unique($domains));
    }
}
