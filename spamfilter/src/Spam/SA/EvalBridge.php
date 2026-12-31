<?php

declare(strict_types=1);

namespace App\Spam\SA;

use App\Imap\NormalizedMessage;
use App\Spam\BlacklistChecker;
use App\Spam\DnsblChecker;
use App\Spam\HeuristicScorer;

/**
 * Connects the existing PHP checks (heuristics, Bayes, blacklist, DNSBL) to the
 * SpamAssassin engine as eval functions.
 *
 * The expensive checks are run once per message and cached in the instance, so
 * that several rules can use the same results.
 */
final class EvalBridge
{
    private HeuristicScorer $heuristics;

    private ?BlacklistChecker $blacklists = null;

    private ?DnsblChecker $dnsbl = null;

    private ?\App\Spam\BayesBackend $bayes = null;

    private int $lastMessageUid = -1;

    /** @var array{points:int,reasons:array<int,array{label:string,points:int,source:string}>}|null */
    private ?array $heuristicCache = null;

    /** @var array<string,mixed>|null */
    private ?array $blacklistCache = null;

    /** @var array{listed:bool,zones:array<int,string>,error:bool}|null */
    private ?array $dnsblIpCache = null;

    /** @var array{listed:bool,zones:array<int,string>,error:bool}|null */
    private ?array $dnsblDomainCache = null;

    /** @var array{probability:float,trained:bool,reason:string}|null */
    private ?array $bayesCache = null;

    public function __construct(private readonly int $mailboxId = 0)
    {
        $this->heuristics = new HeuristicScorer($mailboxId);
    }

    public function register(EvalRegistry $registry, ?\App\Spam\BayesBackend $bayes = null): void
    {
        $this->bayes = $bayes;

        // --- Heuristics: total score ---
        $registry->register('check_heuristic', function (NormalizedMessage $m): bool {
            return $this->heuristicPoints($m) > 0;
        });

        $registry->register('check_heuristic_min', function (NormalizedMessage $m, array $args): bool {
            $min = (int) ($args[0] ?? 1);
            return $this->heuristicPoints($m) >= $min;
        });

        // Individual heuristic reasons (substring in the label)
        $registry->register('check_heuristic_reason', function (NormalizedMessage $m, array $args): bool {
            $needle = strtolower(trim((string) ($args[0] ?? ''), "'\" "));
            if ($needle === '') {
                return false;
            }
            $result = $this->heuristic($m);
            foreach ($result['reasons'] as $reason) {
                if (str_contains(strtolower((string) $reason['label']), $needle)) {
                    return true;
                }
            }
            return false;
        });

        // --- Bayes ---
        $registry->register('check_bayes', function (NormalizedMessage $m, array $args): bool {
            $min = (float) ($args[0] ?? 0.0);
            $max = isset($args[1]) ? (float) $args[1] : 1.0;
            $result = $this->bayesResult($m);
            if (!($result['trained'] ?? false)) {
                return false;
            }
            $prob = (float) $result['probability'];
            return $prob > $min && $prob <= $max;
        });

        // --- Blacklist ---
        $registry->register('check_blacklist', function (NormalizedMessage $m, array $args): bool {
            $min = (int) ($args[0] ?? 1);
            return $this->blacklistPoints($m) >= $min;
        });

        $registry->register('check_blacklist_hard', function (NormalizedMessage $m): bool {
            return (bool) ($this->blacklistResult($m)['hard'] ?? false);
        });

        // --- DNSBL ---
        $registry->register('check_dnsbl_ip', function (NormalizedMessage $m): bool {
            return (bool) ($this->dnsblIp($m)['listed'] ?? false);
        });

        $registry->register('check_dnsbl_domain', function (NormalizedMessage $m): bool {
            return (bool) ($this->dnsblDomain($m)['listed'] ?? false);
        });
    }

    private function resetIfNeeded(NormalizedMessage $m): void
    {
        if ($m->uid === $this->lastMessageUid) {
            return;
        }
        $this->lastMessageUid = $m->uid;
        $this->heuristicCache = null;
        $this->blacklistCache = null;
        $this->dnsblIpCache = null;
        $this->dnsblDomainCache = null;
        $this->bayesCache = null;
    }

    /** @return array{points:int,reasons:array<int,array{label:string,points:int,source:string}>} */
    private function heuristic(NormalizedMessage $m): array
    {
        $this->resetIfNeeded($m);
        if ($this->heuristicCache === null) {
            $this->heuristicCache = $this->heuristics->score($m);
        }
        return $this->heuristicCache;
    }

    private function heuristicPoints(NormalizedMessage $m): int
    {
        return (int) ($this->heuristic($m)['points'] ?? 0);
    }

    /** @return array<string,mixed> */
    private function blacklistResult(NormalizedMessage $m): array
    {
        $this->resetIfNeeded($m);
        if ($this->blacklistCache === null) {
            $this->blacklists ??= new BlacklistChecker($this->mailboxId);
            $this->blacklistCache = $this->blacklists->check($m);
        }
        return $this->blacklistCache;
    }

    private function blacklistPoints(NormalizedMessage $m): int
    {
        return (int) ($this->blacklistResult($m)['points'] ?? 0);
    }

    /** @return array{listed:bool,zones:array<int,string>,error:bool} */
    private function dnsblIp(NormalizedMessage $m): array
    {
        $this->resetIfNeeded($m);
        if ($this->dnsblIpCache === null) {
            $this->dnsbl ??= new DnsblChecker();
            $ip = $m->senderIp();
            $this->dnsblIpCache = ($ip !== '' && DnsblChecker::isIpv4($ip))
                ? $this->dnsbl->checkIp($ip)
                : ['listed' => false, 'zones' => [], 'error' => false];
        }
        return $this->dnsblIpCache;
    }

    /** @return array{listed:bool,zones:array<int,string>,error:bool} */
    private function dnsblDomain(NormalizedMessage $m): array
    {
        $this->resetIfNeeded($m);
        if ($this->dnsblDomainCache === null) {
            $this->dnsbl ??= new DnsblChecker();
            $this->dnsblDomainCache = $m->fromDomain !== ''
                ? $this->dnsbl->checkDomain($m->fromDomain)
                : ['listed' => false, 'zones' => [], 'error' => false];
        }
        return $this->dnsblDomainCache;
    }

    /** @return array{probability:float,trained:bool,reason:string} */
    private function bayesResult(NormalizedMessage $m): array
    {
        $this->resetIfNeeded($m);
        if ($this->bayesCache === null) {
            if ($this->bayes === null) {
                $this->bayesCache = ['probability' => 0.0, 'trained' => false, 'reason' => \App\Support\Lang::t('x.no_backend', 'no backend')];
            } else {
                $text = trim($m->subject . "\n" . $m->text);
                $this->bayesCache = $this->bayes->classify($text);
            }
        }
        return $this->bayesCache;
    }
}
