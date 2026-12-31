<?php

declare(strict_types=1);

namespace App\Spam\SA;

/**
 * Represents a single SpamAssassin rule.
 */
final class Rule
{
    public const TYPE_HEADER  = 'header';
    public const TYPE_BODY    = 'body';
    public const TYPE_RAWBODY = 'rawbody';
    public const TYPE_FULL    = 'full';
    public const TYPE_URI     = 'uri';
    public const TYPE_META    = 'meta';
    public const TYPE_MIMEHEADER = 'mimeheader';

    /**
     * @param array<string, mixed> $scores four scores for the different score sets (0..3)
     * @param array<string, bool> $tflags flags such as net, nice, multiple, noautolearn
     */
    public function __construct(
        public string $name,
        public string $type,
        public string $definition,
        public array $scores = [1.0, 1.0, 1.0, 1.0],
        public string $description = '',
        public array $tflags = [],
        public int $priority = 0
    ) {
    }

    public function isSubrule(): bool
    {
        return str_starts_with($this->name, '__');
    }

    public function isTestrule(): bool
    {
        return str_starts_with($this->name, 'T_');
    }

    public function getScore(int $scoreset = 3): float
    {
        if ($this->isSubrule()) {
            return 0.0;
        }

        return (float) ($this->scores[$scoreset] ?? $this->scores[0] ?? 1.0);
    }
}
