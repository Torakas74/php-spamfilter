<?php

declare(strict_types=1);

namespace App\Blacklist;

/**
 * Checks whether an IPv4 address lies in one of the CIDR blocks of a
 * Spamhaus DROP list.
 *
 * The networks are grouped by prefix length, so a check costs at most
 * 25 hash lookups instead of a linear pass.
 */
final class CidrSet
{
    /** @var array<int,array<int,bool>> network per prefix length */
    private array $networks = [];

    /** @param array<int,string> $cidrs */
    public function __construct(array $cidrs = [])
    {
        foreach ($cidrs as $cidr) {
            $this->add((string) $cidr);
        }
    }

    public function add(string $cidr): bool
    {
        $cidr = trim($cidr);
        if ($cidr === '' || str_starts_with($cidr, ';') || str_starts_with($cidr, '#')) {
            return false;
        }

        $parts = explode('/', $cidr, 2);
        $ip = trim($parts[0]);
        $length = isset($parts[1]) ? (int) $parts[1] : 32;

        $value = self::ipToInt($ip);
        if ($value === null || $length < 0 || $length > 32) {
            return false;
        }

        $mask = $length === 0 ? 0 : (0xFFFFFFFF << (32 - $length)) & 0xFFFFFFFF;
        $network = $value & $mask;

        $this->networks[$length][$network] = true;

        return true;
    }

    public function contains(string $ip): bool
    {
        $value = self::ipToInt($ip);
        if ($value === null) {
            return false;
        }

        for ($length = 32; $length >= 8; $length--) {
            if (!isset($this->networks[$length])) {
                continue;
            }
            $mask = (0xFFFFFFFF << (32 - $length)) & 0xFFFFFFFF;
            if (isset($this->networks[$length][$value & $mask])) {
                return true;
            }
        }

        return false;
    }

    public function count(): int
    {
        $total = 0;
        foreach ($this->networks as $entries) {
            $total += count($entries);
        }

        return $total;
    }

    private static function ipToInt(string $ip): ?int
    {
        $long = ip2long($ip);
        if ($long === false) {
            return null;
        }

        return $long & 0xFFFFFFFF;
    }
}
