<?php

declare(strict_types=1);

namespace App\Spam;

use App\Blacklist\RdapClient;
use App\Blacklist\SourceLoader;
use App\Blacklist\SourceRegistry;
use App\Config\Settings;
use App\Imap\NormalizedMessage;
use App\Support\Logger;

/**
 * Checks the external lists (Spamhaus DROP, OpenPhish, Tor, disposable domains,
 * blocklist.de …) as well as the user-maintained address rules.
 *
 * The whole blacklist contribution is capped: no single source may decide the
 * classification on its own.
 */
final class BlacklistChecker
{
    public function __construct(private readonly int $mailboxId = 0)
    {
    }

    /**
     * @return array{points:int,reasons:array<int,array{label:string,points:int,source:string}>,hard:bool,whitelist_conflict:bool,domain_new:bool}
     */
    public function check(NormalizedMessage $message, bool $externalSources = true): array
    {
        $reasons = [];
        $points = 0;
        $hard = false;
        $domainNew = false;

        // 1) User-maintained rules
        $rules = RuleRepository::evaluate($message, $this->mailboxId);
        if ($rules['decision'] === 'blacklist') {
            Logger::info('log.blacklisted_by_rule', ['mailbox' => $this->mailboxId]);
            $rulePoints = (int) $rules['points'];
            $points += $rulePoints;
            $hard = $hard || (bool) $rules['hard'];
            foreach ($rules['matched'] as $rule) {
                $reasons[] = [
                    'label'  => sprintf(\App\Support\Lang::t('x.rule', 'Rule: %s'), $rule['pattern']),
                    'points' => $rulePoints,
                    'source' => 'regeln',
                ];
            }
        }

        $ip = $message->senderIp();
        $domain = $message->fromDomain;
        /** @var array<string,int> $sourcePointsSum points per external source */
        $sourcePointsSum = [];

        // 2) External sources
        foreach ($externalSources ? SourceRegistry::enabled() : [] as $name => $source) {
            $target = (string) ($source['target'] ?? '');
            $sourcePoints = SourceRegistry::points($name, (int) ($source['points'] ?? 0));
            $hitsBefore = count($reasons);

            if ($target === 'sender_ip' && $ip !== '') {
                if ($this->ipMatches($name, (string) $source['kind'], $ip)) {
                    $points += $sourcePoints;
                    $sourcePointsSum['liste:' . $name] = ($sourcePointsSum['liste:' . $name] ?? 0) + $sourcePoints;
                    $reasons[] = [
                        'label'  => (string) $source['label'] . ' (IP ' . $ip . ')',
                        'points' => $sourcePoints,
                        'source' => 'liste:' . $name,
                    ];
                    Logger::debug('log.blacklist_ip', ['mailbox' => $this->mailboxId, 'list' => $name, 'ip' => $ip]);
                }
            } elseif ($target === 'sender_domain' && $domain !== '') {
                if ($this->domainMatches($name, (string) $source['kind'], $domain)) {
                    $points += $sourcePoints;
                    $sourcePointsSum['liste:' . $name] = ($sourcePointsSum['liste:' . $name] ?? 0) + $sourcePoints;
                    $reasons[] = [
                        'label'  => (string) $source['label'] . ' (' . $domain . ')',
                        'points' => $sourcePoints,
                        'source' => 'liste:' . $name,
                    ];
                    Logger::debug('log.blacklist_domain', ['mailbox' => $this->mailboxId, 'list' => $name, 'domain' => $domain]);
                }
            } elseif ($target === 'link') {
                foreach ($message->links as $link) {
                    if ($this->urlMatches($name, (string) $source['kind'], $link)) {
                        $points += $sourcePoints;
                        $sourcePointsSum['liste:' . $name] = ($sourcePointsSum['liste:' . $name] ?? 0) + $sourcePoints;
                        $reasons[] = [
                            'label'  => (string) $source['label'] . ' (' . \App\Blacklist\UrlMatcher::host($link) . ')',
                            'points' => $sourcePoints,
                            'source' => 'liste:' . $name,
                        ];
                        Logger::debug('log.blacklist_link', ['mailbox' => $this->mailboxId, 'list' => $name, 'url' => $link]);
                        break;
                    }
                }
            }

            $checked = match ($target) {
                'sender_ip'     => $ip !== '',
                'sender_domain' => $domain !== '',
                default         => $message->links !== [],
            };
            Logger::debug('log.source_result', [
                'mailbox' => $this->mailboxId,
                'list'    => $name,
                'result'  => match (true) {
                    !SourceLoader::exists($name)   => \App\Support\Lang::t('x.check_list_missing', 'list missing'),
                    !$checked                      => \App\Support\Lang::t('x.check_nothing', 'nothing to check'),
                    count($reasons) > $hitsBefore  => \App\Support\Lang::t('x.check_hit', 'hit'),
                    default                        => \App\Support\Lang::t('x.check_clean', 'no hit'),
                },
            ]);
        }

        // 3) Domain age (RDAP) – phishing domains are often only days old.
        if ($externalSources && RdapClient::enabled() && $domain !== '') {
            $days = RdapClient::ageInDays($domain);
            if ($days !== null && $days <= Settings::getInt('rdap.new_domain_days', 30)) {
                $sourcePoints = Settings::getInt('points.new_domain', 4);
                $points += $sourcePoints;
                $sourcePointsSum['rdap'] = ($sourcePointsSum['rdap'] ?? 0) + $sourcePoints;
                $domainNew = true;
                $reasons[] = [
                    'label'  => sprintf(\App\Support\Lang::t('x.domain_registered_days', 'Domain registered only %d day(s) ago'), $days),
                    'points' => $sourcePoints,
                    'source' => 'rdap',
                ];
            }
        }

        // 4) Capping: no single source may decide the classification on its own. A single
        // source is limited to at most points.single_source_max (default 4):
        // pBl = points / 6 thereby stays below the spam threshold of 0.80. Only several
        // sources or signals together can exceed the threshold.
        // Hard rules of one's own (hard) are not affected.
        $singleMax = Settings::getInt('points.single_source_max', 4);
        if ($singleMax > 0) {
            if (count($sourcePointsSum) === 1) {
                $onlySource = reset($sourcePointsSum);
                if (is_int($onlySource) && $onlySource > $singleMax) {
                    $points -= $onlySource - $singleMax;
                }
            } elseif ($sourcePointsSum === [] && $points > $singleMax && !$hard) {
                // Only a single rule without the hard flag: limit as well.
                $points = $singleMax;
            }
        }

        $max = Settings::getInt('points.blacklist_max', 20);
        if ($max > 0 && $points > $max) {
            $points = $max;
        }

        return [
            'points'             => max(0, $points),
            'reasons'            => $reasons,
            'hard'               => $hard,
            'whitelist_conflict' => false,
            'domain_new'         => $domainNew,
        ];
    }

    private function ipMatches(string $name, string $kind, string $ip): bool
    {
        if ($kind === 'cidr') {
            $set = SourceLoader::cidr($name);

            return $set !== null && $set->contains($ip);
        }

        return SourceLoader::contains($name, $ip);
    }

    private function domainMatches(string $name, string $kind, string $domain): bool
    {
        if ($kind === 'ranked_domain') {
            // Tranco is an allow list: NOT contained = unknown domain.
            return !SourceLoader::contains($name, $domain);
        }

        if (SourceLoader::contains($name, $domain)) {
            return true;
        }

        // Also match subdomains of a listed domain.
        $parts = explode('.', $domain);
        while (count($parts) > 2) {
            array_shift($parts);
            if (SourceLoader::contains($name, implode('.', $parts))) {
                return true;
            }
        }

        return false;
    }

    private function urlMatches(string $name, string $kind, string $url): bool
    {
        $normalized = \App\Blacklist\UrlMatcher::normalize($url);
        if ($normalized === '') {
            return false;
        }

        if ($kind === 'hostfile') {
            // Exactly this host; subdomains and parent domains do not count.
            return SourceLoader::contains($name, \App\Blacklist\UrlMatcher::host($normalized));
        }

        return SourceLoader::contains($name, $normalized);
    }
}
