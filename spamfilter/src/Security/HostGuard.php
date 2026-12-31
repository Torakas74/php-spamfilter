<?php

declare(strict_types=1);

namespace App\Security;

use App\Config\Config;
use App\Support\Lang;

/**
 * Checks the mail servers entered by users. Without this check someone could
 * reach internal services through the web space.
 *
 * Only mail ports and publicly reachable addresses are allowed. Whoever runs a
 * mail server in their own network sets ALLOW_PRIVATE_MAIL_HOSTS = true in
 * config/local.php.
 *
 * Limit: the IMAP and SMTP libraries resolve the name again when connecting. The
 * check happens immediately before; the gap in between remains.
 */
final class HostGuard
{
    private const PORTS = ['imap' => [143, 993], 'smtp' => [25, 465, 587, 2525]];

    /** @return string|null reason for rejection, null if allowed */
    public static function check(string $host, int $port, string $kind): ?string
    {
        if (!in_array($port, self::PORTS[$kind], true)) {
            return sprintf(Lang::t('u.port_not_allowed', 'Port %d is not allowed. Allowed: %s.'), $port, implode(', ', self::PORTS[$kind]));
        }

        $literal = trim($host, '[]');
        // Only a host name or an IP address: no additions such as "/novalidate-cert",
        // "}" or a list of several servers.
        if (filter_var($literal, FILTER_VALIDATE_IP) === false
            && preg_match('/^(?=.{1,190}$)[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*\.?$/iD', $host) !== 1) {
            return Lang::t('u.host_invalid', 'The server name is invalid.');
        }
        if (Config::bool('ALLOW_PRIVATE_MAIL_HOSTS')) {
            return null;
        }

        $addresses = self::resolve($literal);
        if ($addresses === []) {
            return sprintf(Lang::t('u.host_unresolvable', 'The server name "%s" cannot be resolved.'), $host);
        }
        foreach ($addresses as $address) {
            if (!self::isPublic($address)) {
                return sprintf(Lang::t('u.host_internal', 'The server "%s" points to an internal address and is not allowed.'), $host);
            }
        }

        return null;
    }

    public static function isPublic(string $address): bool
    {
        // GLOBAL_RANGE excludes private, loopback, link-local and carrier NAT networks.
        return filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) !== false
            && preg_match('/^(22[4-9]|23\d)\.|^ff/i', $address) !== 1; // Multicast
    }

    /** @return list<string> */
    private static function resolve(string $host): array
    {
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return [$host];
        }
        $addresses = gethostbynamel($host) ?: [];
        if (function_exists('dns_get_record')) {
            foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $record) {
                $addresses[] = (string) ($record['ipv6'] ?? '');
            }
        }

        return array_values(array_filter($addresses));
    }
}
