<?php

declare(strict_types=1);

namespace App\Spam;

/**
 * Result of the spam rating of a message.
 */
final class SpamDecision
{
    /**
     * @param array<int,array{label:string,points:int,source:string}> $reasons
     * @param array<int,string> $flags
     */
    public function __construct(
        public readonly float $probability,
        public readonly int $points,
        public readonly array $reasons,
        public readonly bool $whitelisted,
        public readonly bool $blacklisted,
        public readonly float $bayesProbability,
        public readonly int $heuristicPoints,
        public readonly int $blacklistPoints,
        public readonly int $dnsblPoints,
        public readonly array $flags = [],
        public readonly string $apiResult = 'none',
        /** Action of the matching blacklist rule: move, delete or trial. */
        public readonly string $ruleAction = 'move',
        public readonly string $rulePattern = '',
        /** @var array<string,mixed> shares of the methods for the "Why?" view. */
        public readonly array $breakdown = [],
    ) {
    }

    /**
     * Fusion of the evidence into one probability (noisy-OR).
     *
     * P = 1 − Π (1 − p_i)
     *
     * @param float $pBayes  0..1 (0 if the model is not trained)
     * @param float $pHeur   0..1
     * @param float $pBl     0..1
     * @param float $pDnsbl  0..1
     * @param float $pSa     0..1 (SpamAssassin, see saEvidence())
     */
    public static function fuse(float $pBayes, float $pHeur, float $pBl, float $pDnsbl, float $pSa = 0.0): float
    {
        $pSa = max(0.0, min(0.99, $pSa));
        $pBayes = max(0.0, min(1.0, $pBayes));
        $pHeur = max(0.0, min(1.0, $pHeur));
        $pBl = max(0.0, min(1.0, $pBl));
        $pDnsbl = max(0.0, min(1.0, $pDnsbl));

        return 1.0 - ((1.0 - $pBayes) * (1.0 - $pHeur) * (1.0 - $pBl) * (1.0 - $pDnsbl) * (1.0 - $pSa));
    }

    /**
     * Bayes yields a probability where 0.5 means "undecided". Only the part above it
     * counts as evidence, otherwise every unclear mail would already fill half of the
     * sum.
     */
    public static function bayesEvidence(float $probability): float
    {
        return max(0.0, min(1.0, ($probability - 0.5) * 2.0));
    }

    /**
     * SpamAssassin score as evidence: at the threshold ($required, usually 5.0) the
     * result is 0.8, i.e. this filter's default threshold.
     */
    public static function saEvidence(float $score, float $required = 5.0): float
    {
        return $score > 0.0 && $required > 0.0 ? min(0.99, 1.0 - 0.2 ** ($score / $required)) : 0.0;
    }

    public function isSpam(float $threshold): bool
    {
        return $this->probability >= $threshold;
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        return [
            'probability'      => round($this->probability, 4),
            'points'           => $this->points,
            'reasons'          => $this->reasons,
            'whitelisted'      => $this->whitelisted,
            'blacklisted'      => $this->blacklisted,
            'bayes'            => round($this->bayesProbability, 4),
            'heuristic_points' => $this->heuristicPoints,
            'blacklist_points' => $this->blacklistPoints,
            'dnsbl_points'     => $this->dnsblPoints,
            'flags'            => $this->flags,
        ];
    }

    /** Short description of the reasons for the log. */
    public function summary(): string
    {
        if ($this->reasons === []) {
            return \App\Support\Lang::t('x.no_signals', 'no signals');
        }
        $parts = [];
        foreach ($this->reasons as $reason) {
            $parts[] = $reason['label'] . ' (+' . $reason['points'] . ')';
        }

        return implode(', ', $parts);
    }
}
