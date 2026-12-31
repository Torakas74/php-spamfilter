<?php

declare(strict_types=1);

namespace App\Spam;

/**
 * Interface of the Bayes backends.
 *
 * Three implementations: gecka (language background tables), byjg
 * (Robinson-Fisher) and custom (own Naive Bayes logic on bayes_tokens).
 */
interface BayesBackend
{
    public function name(): string;

    public function isAvailable(): bool;

    /**
     * @return array{available:bool,trained_spam:int,trained_ham:int,reason:string}
     */
    public function status(): array;

    /**
     * @return array{probability:float,trained:bool,reason:string}
     */
    public function classify(string $text): array;

    public function learn(string $text, bool $spam): bool;

    public function unlearn(string $text, bool $spam): bool;

    public function rotate(): bool;
}
