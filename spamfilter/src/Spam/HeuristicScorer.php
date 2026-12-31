<?php

declare(strict_types=1);

namespace App\Spam;

use App\Support\Lang;
use App\Config\Settings;
use App\Imap\NormalizedMessage;
use App\Spam\SA\MessageContext;
use App\Support\Logger;

/**
 * Heuristic rating of a message.
 *
 * Each rule yields points and a reason, so that the dashboard and the log show
 * why a mail was moved.
 */
final class HeuristicScorer
{
    /** @var array<int,array{label:string,points:int,source:string}> */
    private array $reasons = [];

    private int $points = 0;

    public function __construct(private readonly int $mailboxId = 0)
    {
    }

    /**
     * @return array{points:int,reasons:array<int,array{label:string,points:int,source:string}>}
     */
    public function score(NormalizedMessage $message): array
    {
        $this->reasons = [];
        $this->points = 0;

        $this->checkAuthentication($message);
        $this->checkAddresses($message);
        $this->checkStructure($message);
        $this->checkLinks($message);
        $this->checkKeywords($message);

        return ['points' => $this->points, 'reasons' => $this->reasons];
    }

    /**
     * Words mixing Latin letters with look-alike characters (mathematical alphabets,
     * Cyrillic, Greek) to get past word filters. Whole words in another script do
     * not count.
     */
    public static function disguisedWords(string $subject): int
    {
        $count = 0;
        foreach (preg_split('/\s+/u', $subject) ?: [] as $word) {
            if (preg_match('/\p{Latin}/u', $word) === 1
                && preg_match('/[\x{1D400}-\x{1D7FF}]|\p{Cyrillic}|\p{Greek}/u', $word) === 1) {
                $count++;
            }
        }

        return $count;
    }

    /**
     * Random characters or Base64 remnants in the text. Only long ASCII sequences
     * mixing upper case, lower case and digits are counted: languages without spaces
     * (Thai, Chinese), long compound words and separator lines are not obfuscation.
     */
    public static function looksObfuscated(string $text): bool
    {
        if (strlen($text) <= 200) {
            return false;
        }

        $gibberish = 0;
        $block = false;
        foreach (preg_split('/\s+/', $text) ?: [] as $word) {
            if (preg_match('~^(?=[^a-z]*[a-z])(?=[^A-Z]*[A-Z])(?=\D*\d)[A-Za-z0-9+/=]{31,}$~', $word) === 1) {
                $gibberish++;
                $block = $block || strlen($word) >= 50;
            }
        }

        return $block || $gibberish > 3;
    }

    private function add(string $label, int $points, string $source = 'heuristik'): void
    {
        if ($points === 0) {
            return;
        }
        $this->points += $points;
        $this->reasons[] = ['label' => $label, 'points' => $points, 'source' => $source];
        Logger::debug('log.scorer_rule', ['label' => $label, 'points' => $points, 'source' => $source]);
    }

    private function checkAuthentication(NormalizedMessage $message): void
    {
        $spf = strtolower($message->receivedSpf);
        // Many servers record SPF only in Authentication-Results.
        if ($spf === '' && preg_match('/\bspf=(\w+)/', strtolower($message->authResults), $m) === 1) {
            $spf = $m[1];
        }
        if ($spf !== '') {
            // Mind the order/regex: "softfail" contains "fail" and must not count as a hard
            // failure.
            if (preg_match('/\b(softfail)\b/', $spf) === 1) {
                $this->add(Lang::t('h.spf_softfail', 'SPF softfail'), 2);
            } elseif (preg_match('/\b(fail|permerror|hardfail)\b/', $spf) === 1) {
                $this->add(Lang::t('h.spf_fail', 'SPF failed'), 4);
            } elseif (preg_match('/\bneutral\b/', $spf) === 1) {
                $this->add(Lang::t('h.spf_neutral', 'SPF neutral'), 1);
            }
        } else {
            $this->add(Lang::t('h.spf_missing', 'SPF header missing'), 1);
        }

        $auth = strtolower($message->authResults);
        if ($auth !== '') {
            if (preg_match('/dkim=(fail|permerror|permfail|hardfail|softfail)/', $auth) === 1) {
                $this->add(Lang::t('h.dkim_fail', 'DKIM failed'), 4);
            } elseif (preg_match('/dkim=pass/', $auth) !== 1 && str_contains($auth, 'dkim=')) {
                $this->add(Lang::t('h.dkim_nopass', 'DKIM not passed'), 2);
            } elseif (!str_contains($auth, 'dkim=')) {
                $this->add(Lang::t('h.dkim_missing', 'DKIM header missing'), 1);
            }

            if (preg_match('/dmarc=(fail|permerror|reject)/', $auth) === 1) {
                $this->add(Lang::t('h.dmarc_fail', 'DMARC failed'), 5);
            } elseif (preg_match('/dmarc=none/', $auth) === 1) {
                $this->add(Lang::t('h.dmarc_none', 'DMARC only p=none'), 1);
            }
        }

        // Alignment: the domain from SPF/DKIM has to match the sender domain.
        $aligned = SenderAuth::alignedDomains($message->authResults);
        if ($aligned !== [] && $message->fromDomain !== ''
            && !in_array(MessageContext::orgDomain($message->fromDomain), $aligned, true)) {
            $this->add(Lang::t('h.alignment', 'Domain does not match the authentication'), 6);
        }
    }

    private function checkAddresses(NormalizedMessage $message): void
    {
        if ($message->fromAddress === '' || !str_contains($message->fromAddress, '@')) {
            $this->add(Lang::t('h.from_invalid', 'Sender address missing or invalid'), 4);
        }

        // Mailing lists and newsletter services regularly set Return-Path and Reply-To
        // to their own domains.
        $isList = isset($message->headers['list-id']) || isset($message->headers['list-unsubscribe'])
            || isset($message->headers['list-post']);
        $from = $message->fromDomain !== '' ? MessageContext::orgDomain($message->fromDomain) : '';

        if (!$isList && $from !== '' && $message->returnPathDomain !== ''
            && MessageContext::orgDomain($message->returnPathDomain) !== $from) {
            $this->add(Lang::t('h.return_path', 'Return-Path does not match the sender domain'), 3);
        }

        if (!$isList && $from !== '' && $message->replyToDomain !== ''
            && MessageContext::orgDomain($message->replyToDomain) !== $from) {
            $this->add(Lang::t('h.reply_to', 'Reply-To does not match the sender domain'), 6);
        }

        if ($this->hasMixedScripts($message->fromDomain)) {
            $this->add(Lang::t('h.mixed_scripts', 'Sender domain mixes scripts'), 4);
        }

        $mailers = Settings::getArray('heuristic.suspicious_mailers');
        $xMailer = mb_strtolower($message->xMailer, 'UTF-8');
        if ($xMailer !== '' && is_array($mailers)) {
            foreach ($mailers as $needle) {
                if ($needle !== '' && str_contains($xMailer, mb_strtolower((string) $needle, 'UTF-8'))) {
                    $this->add(sprintf(Lang::t('h.mailer', 'Suspicious mail client (%s)'), $needle), 3);
                    break;
                }
            }
        }
    }

    private function checkStructure(NormalizedMessage $message): void
    {
        if (!$message->hasTextPart && $message->hasHtmlPart) {
            $this->add(Lang::t('h.html_only', 'HTML only, no text part'), 2);
        }

        if ($message->hasHtmlPart && !$message->hasTextPart && trim(strip_tags($message->text)) === '') {
            $this->add(Lang::t('h.html_empty', 'HTML without visible text'), 3);
        }

        if (self::disguisedWords($message->subject) >= 4) {
            $this->add(Lang::t('h.disguised_subject', 'Subject disguised with lookalike characters'), 15);
        }

        if (self::looksObfuscated($message->text)) {
            $this->add(Lang::t('h.obfuscated', 'Suspicious, unreadable body (obfuscation)'), 8);
        }

        if ($message->preheader !== null && $message->subject !== '') {
            $preheader = mb_strtolower(trim($message->preheader), 'UTF-8');
            $subject = mb_strtolower(trim($message->subject), 'UTF-8');
            if ($preheader !== '' && $subject !== '' && $preheader !== $subject
                && !str_contains($subject, substr($preheader, 0, 20))) {
                $this->add(Lang::t('h.preview', 'Preview text does not match the subject'), 2);
            }
        }
    }

    private function checkLinks(NormalizedMessage $message): void
    {
        $linkCount = count($message->links);
        $domainCount = count($message->linkDomains);

        if ($linkCount > 20) {
            $this->add(sprintf(Lang::t('h.many_links', 'Very many links (%d)'), $linkCount), 2);
        }
        if ($domainCount > 10) {
            $this->add(sprintf(Lang::t('h.many_domains', 'Many different link domains (%d)'), $domainCount), 3);
        }

        foreach ($message->links as $link) {
            $host = parse_url($link, PHP_URL_HOST);
            if (is_string($host) && preg_match('/^\d{1,3}(\.\d{1,3}){3}$/', $host) === 1) {
                $this->add(Lang::t('h.ip_link', 'Link to an IP address'), 2);
                break;
            }
        }

        $shorteners = Settings::getArray('heuristic.shorteners');
        if ($shorteners !== []) {
            foreach ($message->linkDomains as $domain) {
                foreach ($shorteners as $shortener) {
                    $shortener = ltrim(mb_strtolower((string) $shortener, 'UTF-8'), '.');
                    if ($shortener !== '' && ($domain === $shortener || str_ends_with($domain, '.' . $shortener))) {
                        $this->add(sprintf(Lang::t('h.short_url', 'Short URL in text (%s)'), $shortener), 3);
                        break 2;
                    }
                }
            }
        }
    }

    private function checkKeywords(NormalizedMessage $message): void
    {
        $haystack = mb_strtolower($message->subject . ' ' . $message->text, 'UTF-8');

        $categories = Settings::getArray('heuristic.phishing_categories');
        if (is_array($categories)) {
            foreach ($categories as $category => $words) {
                if (!is_array($words)) {
                    continue;
                }
                foreach ($words as $word) {
                    $word = mb_strtolower((string) $word, 'UTF-8');
                    // Only at the start of a word: "bank" matches "Bankkonto", not "Datenbank".
                    if ($word !== '' && preg_match('/(?<![\p{L}\p{N}])' . preg_quote($word, '/') . '/u', $haystack) === 1) {
                        $this->add(sprintf(Lang::t('h.phishing', 'Phishing category: %s'), $category), 3);
                        break 2;
                    }
                }
            }
        }

        $keywords = Settings::getArray('heuristic.keywords');
        $hits = 0;
        if (is_array($keywords)) {
            foreach ($keywords as $keyword) {
                $keyword = mb_strtolower((string) $keyword, 'UTF-8');
                if ($keyword === '' || strlen($keyword) < 3) {
                    continue;
                }
                if (str_contains($haystack, $keyword)) {
                    $hits++;
                    if ($hits >= 3) {
                        break;
                    }
                }
            }
        }
        if ($hits > 0) {
            $this->add(sprintf(Lang::t('h.keywords', 'Own keyword list matched (%d)'), $hits), min(6, $hits * 2));
        }
    }

    /** Checks for mixed scripts (e.g. Cyrillic characters in a domain). */
    private function hasMixedScripts(string $domain): bool
    {
        if ($domain === '') {
            return false;
        }

        $decoded = $domain;
        if (str_starts_with($domain, 'xn--')) {
            $converted = @idn_to_utf8($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
            if (is_string($converted) && $converted !== '') {
                $decoded = $converted;
            }
        }

        $latin = preg_match_all('/\p{Latin}/u', $decoded) ?: 0;
        $other = preg_match_all('/\p{Cyrillic}|\p{Greek}|\p{Armenian}|\p{Hebrew}/u', $decoded) ?: 0;

        return $latin > 0 && $other > 0;
    }
}
