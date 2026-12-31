<?php

declare(strict_types=1);

namespace App\Spam;

use App\Config\Settings;
use App\Imap\NormalizedMessage;
use App\Support\Logger;

/**
 * Brings all methods together and makes the decision.
 *
 * Bayes (p_bayes) · heuristics (p_heur) · blacklists (p_bl) · DNSBL (p_dnsbl)
 * are combined into a probability through noisy-OR:
 *
 *     P_final = 1 − Π (1 − p_i)
 *
 * Advantage: each method can deliver high evidence on its own, and P_final
 * remains a real probability that can be checked directly against the
 * configurable threshold.
 */
final class SpamProcessor
{
    private BayesBackend $bayes;

    private ?HeuristicScorer $heuristics = null;

    private ?BlacklistChecker $blacklists = null;

    private ?DnsblChecker $dnsbl = null;

    private ?LiveChecker $live = null;

    /** @var array<string, array{is_malicious:bool}> */
    private array $liveCache = [];

    public function __construct(
        private readonly array $mailbox,
        ?BayesBackend $bayes = null,
    ) {
        $this->bayes = $bayes ?? BayesClassifier::forMailbox($mailbox);
    }

    /**
     * @return array<string,mixed>
     */
    public function mailbox(): array
    {
        return $this->mailbox;
    }

    public function bayesBackend(): BayesBackend
    {
        return $this->bayes;
    }

    private ?\App\Spam\SA\Engine $saEngine = null;

    /** The rules are loaded only once per run. */
    private function saEngine(): ?\App\Spam\SA\Engine
    {
        if ($this->saEngine === null) {
            $loadStart = microtime(true);
            $parser = \App\Spam\SA\CoreRuleSet::createParser();
            if ($parser->getRules() === []) {
                return null;
            }
            Logger::debug('log.sa_rules_loaded', ['rules' => count($parser->getRules()), 'ms' => Logger::ms($loadStart)]);
            $this->saEngine = new \App\Spam\SA\Engine($parser);
            // Bayes enters the fusion separately and is therefore not counted again through
            // the BAYES_* rules.
            (new \App\Spam\SA\EvalBridge((int) ($this->mailbox['id'] ?? 0)))->register($this->saEngine->evals());
            $this->saEngine->evals()->setAuthServId(Settings::getString('sa.authserv_id', ''));
            if (Settings::getBool('use_dnsbl', true) && (int) ($this->mailbox['use_dnsbl'] ?? 1) === 1) {
                $this->saEngine->evals()->enableDns(
                    new \App\Spam\SA\DnsLists(maxQueries: Settings::getInt('sa.dns_max_queries', 30)),
                    $parser
                );
            }
        }

        return $this->saEngine;
    }

    public function score(NormalizedMessage $message): SpamDecision
    {
        $mailboxId = (int) ($this->mailbox['id'] ?? 0);
        $reasons = [];

        // 1) User rules (whitelist/blacklist) – highest priority.
        $ruleResult = RuleRepository::evaluate($message, $mailboxId);
        Logger::debug('log.userrules_done', [
            'decision' => $ruleResult['decision'],
            'matched' => array_map(static fn (array $r): array => ['pattern' => $r['pattern'] ?? '', 'action' => $r['action'] ?? ''], $ruleResult['matched'] ?? []),
        ]);
        $unproven = $ruleResult['unproven'];
        if ($unproven) {
            Logger::info('log.whitelist_unproven', ['uid' => $message->uid, 'sender' => $message->fromDomain]);
            $reasons[] = [
                'label'  => \App\Support\Lang::t('x.whitelist_ignored_unproven', 'Whitelist ignored: sender not proven by SPF/DKIM'),
                'points' => 0,
                'source' => 'regeln',
            ];
        }

        if ($ruleResult['decision'] === 'whitelist') {
            Logger::info('log.whitelisted', ['mailbox' => $mailboxId]);
            return new SpamDecision(
                probability: 0.0,
                points: 0,
                reasons: [['label' => \App\Support\Lang::t('x.whitelist_match', 'Whitelist match'), 'points' => 0, 'source' => 'regeln']],
                whitelisted: true,
                blacklisted: false,
                bayesProbability: 0.0,
                heuristicPoints: 0,
                blacklistPoints: 0,
                dnsblPoints: 0,
                flags: $this->whitelistFlags($message),
            );
        }

        if ($ruleResult['decision'] === 'blacklist') {
            Logger::info('log.blacklisted', ['mailbox' => $mailboxId]);
        }

        $times = [];
        $lap = microtime(true);
        $took = static function (string $step) use (&$times, &$lap): void {
            $times[$step] = Logger::ms($lap);
            $lap = microtime(true);
        };

        $text = self::trainingText($message);
        $useBayes = (int) ($this->mailbox['use_bayes'] ?? 1) === 1;
        $useHeuristics = (int) ($this->mailbox['use_heuristics'] ?? 1) === 1;
        $useBlacklists = (int) ($this->mailbox['use_blacklists'] ?? 1) === 1;

        // 2) Bayes
        $bayesResult = $useBayes
            ? $this->bayes->classify($text)
            : ['probability' => 0.0, 'trained' => false, 'reason' => 'deaktiviert'];
        $bayesProbability = (float) $bayesResult['probability'];
        Logger::debug('log.bayes_done', ['mailbox' => $mailboxId, 'probability' => $bayesProbability, 'trained' => $bayesResult['trained'] ?? false]);

        if ($bayesProbability > 0.0) {
            $reasons[] = [
                'label'  => 'Bayes ' . number_format($bayesProbability, 3),
                'points' => (int) round($bayesProbability * 100),
                'source' => 'bayes:' . $this->bayes->name(),
            ];
        }

        $took('bayes');

        // 3) Heuristics
        $heuristicPoints = 0;
        if ($useHeuristics) {
            $heuristics = $this->heuristics ?? new HeuristicScorer($mailboxId);
            $this->heuristics = $heuristics;
            $heuristic = $heuristics->score($message);
            Logger::debug('log.heuristic_done', ['mailbox' => $mailboxId, 'points' => $heuristic['points']]);
            foreach ($heuristic['reasons'] as $reason) {
                $reasons[] = $reason;
            }
            $heuristicPoints = (int) $heuristic['points'];
        }

        $took('heuristic');

        // 4) Blacklists and external sources
        $blacklistPoints = 0;
        $blacklist = ['points' => 0, 'reasons' => [], 'hard' => false, 'domain_new' => false];
        // Own rules count even when the external blacklists are off.
        if ($useBlacklists || $ruleResult['decision'] === 'blacklist') {
            $blacklists = $this->blacklists ?? new BlacklistChecker($mailboxId);
            $this->blacklists = $blacklists;
            $blacklist = $blacklists->check($message, $useBlacklists);
            Logger::debug('log.blcheck_done', ['mailbox' => $mailboxId, 'points' => $blacklist['points']]);
            foreach ($blacklist['reasons'] as $reason) {
                $reasons[] = $reason;
            }
            $blacklistPoints = (int) $blacklist['points'];
        }

        $took('blacklist');

        // Mailbox configuration takes priority over global settings
        $saEnabled = (($this->mailbox['sa_enabled'] ?? null) !== null)
            ? (int) $this->mailbox['sa_enabled']
            : (int) Settings::getInt('sa.enabled', 0);
        $useDnsbl = Settings::getBool('use_dnsbl', true) && (int) ($this->mailbox['use_dnsbl'] ?? 1) === 1;

        // With SpamAssassin its rules query the blocklists; the own check would count the
        // same matches twice.
        $saHandlesDnsbl = false;
        if ($saEnabled === 1 && $useDnsbl) {
            try {
                $saHandlesDnsbl = $this->saEngine() !== null;
            } catch (\Throwable $e) {
                Logger::error('log.sa_load_failed', ['error' => $e->getMessage(), 'mailbox' => $mailboxId]);
            }
        }

        // 5) DNSBL
        $dnsblPoints = 0;
        $dnsbl = $this->dnsbl ?? new DnsblChecker();
        $this->dnsbl = $dnsbl;
        $dnsbl->reset(); // The query limit applies per message.

        if ($useDnsbl && !$saHandlesDnsbl) {
            $ip = $this->senderIp($message);
            Logger::debug('log.sender_ip', ['mailbox' => $mailboxId, 'ip' => $ip !== '' ? $ip : '-']);
            if ($ip !== '' && DnsblChecker::isIpv4($ip)) {
                $ipResult = $dnsbl->checkIp($ip);
                if ($ipResult['listed']) {
                    $dnsblPoints += Settings::getInt('points.dnsbl_ip', 3);
                    $reasons[] = [
                        'label'  => sprintf(\App\Support\Lang::t('x.sender_ip_in_dnsbl', 'Sender IP in DNSBL (%s)'), implode(', ', $ipResult['zones'])),
                        'points' => Settings::getInt('points.dnsbl_ip', 3),
                        'source' => 'dnsbl',
                    ];
                    Logger::debug('log.dnsbl_ip', ['mailbox' => $mailboxId, 'ip' => $ip, 'zones' => $ipResult['zones']]);
                }
            }
            if ($message->fromDomain !== '') {
                $domainResult = $dnsbl->checkDomain($message->fromDomain);
                if ($domainResult['listed']) {
                    $dnsblPoints += Settings::getInt('points.dnsbl_domain', 3);
                    $reasons[] = [
                        'label'  => sprintf(\App\Support\Lang::t('x.sender_domain_in_dnsbl', 'Sender domain in DNSBL (%s)'), implode(', ', $domainResult['zones'])),
                        'points' => Settings::getInt('points.dnsbl_domain', 3),
                        'source' => 'dnsbl',
                    ];
                    Logger::debug('log.dnsbl_domain', ['mailbox' => $mailboxId, 'domain' => $message->fromDomain, 'zones' => $domainResult['zones']]);
                }
            }
            Logger::debug('log.dnsbl_done', ['mailbox' => $mailboxId, 'points' => $dnsblPoints]);
        } else {
            Logger::debug('log.dnsbl_skipped', ['mailbox' => $mailboxId, 'by_spamassassin' => $saHandlesDnsbl]);
        }

        $took('dnsbl');

        // 5.5) Live API check (urlscan.io)
        $livePoints = 0;
        $apiResult = 'none';
        if (Settings::getString('sources.urlscan.key', '') !== '') {
            // The queries run one after another: start them for at most 8 seconds per mail.
            $deadline = microtime(true) + 8;
            foreach ($message->linkDomains as $domain) {
                if (!isset($this->liveCache[$domain])) {
                    if (microtime(true) >= $deadline) {
                        break;
                    }
                    $this->liveCache[$domain] = LiveChecker::checkUrl('https://' . $domain);
                }
                if ($this->liveCache[$domain]['is_malicious']) {
                    $livePoints += 5; // Fixed points
                    $reasons[] = [
                        'label'  => sprintf(\App\Support\Lang::t('x.domain_marked_as_malicious_by_live_check_url', 'Domain marked as malicious by live check (urlscan.io): %s'), $domain),
                        'points' => 5,
                        'source' => 'live_api',
                    ];
                    $apiResult = 'hit';
                    break;
                }
                if ($this->liveCache[$domain]['source'] === 'urlscan_error') {
                    $apiResult = 'unreachable';
                    break;
                }
                $apiResult = 'checked';
            }
            Logger::debug('log.api_done', ['mailbox' => $mailboxId, 'result' => $apiResult, 'points' => $livePoints]);
        }

        $took('live');

        // 6) SpamAssassin rule engine (optional, only if rules are present)
        $saScore = 0.0;
        $saRules = [];

        if ($saEnabled === 1) {
            try {
                $engine = $this->saEngine();
                if ($engine !== null) {
                    $saStart = microtime(true);
                    $saResult = $engine->check($message);
                    $saScore = (float) $saResult['score'];
                    $hits = $saResult['hits'];
                    arsort($hits);
                    $saRules = array_slice($hits, 0, 25, true);
                    if ($hits !== []) {
                        $top = [];
                        foreach (array_slice($hits, 0, 5, true) as $ruleName => $ruleScore) {
                            $top[] = $ruleName . ' ' . number_format($ruleScore, 1);
                        }
                        $reasons[] = [
                            'label'  => 'SpamAssassin ' . number_format($saScore, 1) . ' (' . implode(', ', $top) . ')',
                            'points' => (int) round($saScore),
                            'source' => 'sa',
                        ];
                    }
                    Logger::debug('log.sa_done', [
                        'score' => $saScore,
                        'required' => Settings::getFloat('sa.required_score', 5.0),
                        'hits' => $hits,
                        'dns' => $engine->evals()->dnsStats(),
                        'ms' => Logger::ms($saStart),
                    ]);
                } else {
                    Logger::warning('log.sa_no_rules', ['mailbox' => $mailboxId]);
                }
            } catch (\Throwable $e) {
                // An error in the rules must not prevent the rest of the rating.
                Logger::error('log.sa_failed', ['error' => $e->getMessage(), 'mailbox' => $mailboxId]);
            }
        }

        $took('sa');

        // 7) Fusion
        $pBayes = $bayesResult['trained'] ? $bayesProbability : 0.0;
        $pSa = SpamDecision::saEvidence($saScore, Settings::getFloat('sa.required_score', 5.0));
        $pHeur = min(0.85, $heuristicPoints / 50.0);
        $pBl = min(0.97, $blacklistPoints / 6.0);
        $pDnsbl = min(0.90, $dnsblPoints / 6.0);

        // The live API influences the fusion slightly
        $pLive = ($livePoints > 0) ? 0.8 : 0.0;

        $probability = SpamDecision::fuse(SpamDecision::bayesEvidence($pBayes), $pHeur, $pBl, $pDnsbl, $pSa);
        // "Manual" fusion of live results
        if ($pLive > 0) {
            $probability = 1.0 - ((1.0 - $probability) * (1.0 - $pLive));
        }

        // 7) A blacklist rule set to hard overrides the threshold.
        $hardBlacklist = (bool) ($blacklist['hard'] ?? false);
        if ($hardBlacklist) {
            $probability = max($probability, 0.99);
        }

        $flags = [];
        if ($unproven || ($blacklist['whitelist_conflict'] ?? false)) {
            $flags[] = \App\Support\Lang::t('x.whitelist_match_but_spf_dkim_do_not_match_th', 'Whitelist match, but SPF/DKIM do not match the sender domain');
        }
        if ($blacklist['domain_new'] ?? false) {
            $flags[] = \App\Support\Lang::t('x.sender_domain_was_registered_only_recently', 'Sender domain was registered only recently');
        }

        Logger::debug('log.score_detail', [
            'evidence' => [
                'bayes' => SpamDecision::bayesEvidence($pBayes),
                'heuristic' => $pHeur,
                'blacklist' => $pBl,
                'dnsbl' => $pDnsbl,
                'sa' => $pSa,
                'live' => $pLive,
            ],
            'total' => $probability,
            'hard_rule' => $hardBlacklist,
            'off' => array_keys(array_filter([
                'bayes' => !$useBayes,
                'heuristic' => !$useHeuristics,
                'blacklist' => !$useBlacklists,
                'dnsbl' => !$useDnsbl || $saHandlesDnsbl,
                'live' => Settings::getString('sources.urlscan.key', '') === '',
                'sa' => $saEnabled !== 1,
            ])),
            'reasons' => array_map(static fn (array $r): string => $r['source'] . ': ' . $r['label'] . ' (+' . $r['points'] . ')', $reasons),
            'flags' => $flags,
            'step_ms' => $times,
        ]);

        $decision = new SpamDecision(
            probability: $probability,
            points: $heuristicPoints + $blacklistPoints + $dnsblPoints + $livePoints,
            reasons: $reasons,
            whitelisted: false,
            blacklisted: $ruleResult['decision'] === 'blacklist',
            bayesProbability: $pBayes,
            heuristicPoints: $heuristicPoints,
            blacklistPoints: $blacklistPoints,
            dnsblPoints: $dnsblPoints,
            flags: $flags,
            apiResult: $apiResult,
            ruleAction: (string) ($ruleResult['matched'][0]['action'] ?? 'move'),
            rulePattern: (string) ($ruleResult['matched'][0]['pattern'] ?? ''),
            breakdown: [
                'evidence' => array_map(static fn (float $p): float => round($p, 3), [
                    'bayes' => SpamDecision::bayesEvidence($pBayes),
                    'heuristic' => $pHeur,
                    'blacklist' => $pBl,
                    'dnsbl' => $pDnsbl,
                    'sa' => $pSa,
                    'live' => $pLive,
                ]),
                'threshold' => (float) ($this->mailbox['threshold'] ?? 0.8),
                'reasons' => $reasons,
                'sa_score' => $saScore,
                'sa_rules' => $saRules,
            ],
        );
        // One line per mail with the shares of all methods, so that a wrong decision can
        // be traced without the debug log.
        Logger::info('log.rating', [
            'mailbox'     => $mailboxId,
            'uid'         => $message->uid,
            'sender'      => $message->fromDomain,
            'result'      => $decision->isSpam((float) ($this->mailbox['threshold'] ?? 0.8)) ? 'spam' : 'ham',
            'total'       => round($probability, 3),
            'threshold'   => (float) ($this->mailbox['threshold'] ?? 0.8),
            'bayes'       => $bayesResult['trained'] ? round($bayesProbability, 3) : 'untrained',
            'heuristic'   => $heuristicPoints,
            'blacklist'   => $blacklistPoints,
            'dnsbl'       => $dnsblPoints,
            'sa'          => $saEnabled === 1 ? $saScore : 'off',
        ]);

        return $decision;
    }

    /**
     * Learns a message as spam or ham (feedback loop).
     */
    public function learnForTraining(NormalizedMessage $message, bool $spam): bool
    {
        return $this->bayes->learn($this->learningText($message), $spam);
    }

    public function unlearnForTraining(NormalizedMessage $message, bool $spam): bool
    {
        return $this->bayes->unlearn($this->learningText($message), $spam);
    }

    /**
     * Like trainingText(), but without the subject prefix set by the filter –
     * otherwise learning and unlearning of a marked mail would not match.
     */
    private function learningText(NormalizedMessage $message): string
    {
        $text = self::trainingText($message);
        $prefix = trim((string) ($this->mailbox['spam_prefix'] ?? '[SPAM] '));

        return $prefix !== '' && str_starts_with($text, $prefix) ? ltrim(substr($text, strlen($prefix))) : $text;
    }

    /**
     * Uniform text for classification and training (subject + body).
     */
    public static function trainingText(NormalizedMessage $message): string
    {
        return trim($message->subject . "\n" . $message->text);
    }

    public function backendName(): string
    {
        return $this->bayes->name();
    }

    /**
     * @return array<int,string>
     */
    private function whitelistFlags(NormalizedMessage $message): array
    {
        $flags = [];
        $auth = strtolower($message->authResults);
        $spf = strtolower($message->receivedSpf);

        $conflict = preg_match('/\b(fail|softfail|permerror|hardfail)\b/', $spf) === 1
            || (preg_match('/dkim=(fail|softfail|permerror|hardfail)/', $auth) === 1)
            || (preg_match('/dmarc=(fail|permerror|reject)/', $auth) === 1);

        if ($conflict) {
            $flags[] = \App\Support\Lang::t('x.whitelist_match_but_spf_dkim_do_not_match_th', 'Whitelist match, but SPF/DKIM do not match the sender domain');
        }

        return $flags;
    }

    /** Determines the sender's IP from the Received header. */
    private function senderIp(NormalizedMessage $message): string
    {
        return $message->senderIp();
    }
}
