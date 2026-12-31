<?php

declare(strict_types=1);

namespace App\Spam\SA;

/**
 * Checks for forged delivery paths, broken headers and contradictory contents
 * (modelled on Plugin::HeaderEval, RelayEval, BodyEval, URIEval).
 */
final class HeaderChecks
{
    public static function forgedHotmail(MessageContext $c): bool
    {
        return self::hotmailState($c) === 'forged';
    }

    public static function noHotmail(MessageContext $c): bool
    {
        return self::hotmailState($c) === 'missing';
    }

    private static function hotmailState(MessageContext $c): string
    {
        $received = self::received($c);
        if (preg_match('/from mail pickup service by hotmail\.com with Microsoft SMTPSVC;/', $received) === 1
            || self::gatedThroughHeaderRemover($c)) {
            return '';
        }
        $ip = self::isIpText(self::header($c, 'X-Originating-Ip'));
        $orig = preg_match('/hotmail\.com|msonline\-outlook/', self::header($c, 'X-OriginatorOrg')) === 1;
        $v4 = '\d{1,3}(?:\.\d{1,3}){3}';
        $genuine = [
            [$ip, '/from (?:\S*\.)?hotmail\.com \(\S+\.hotmail(?:\.msn)?\.com[ )]/'],
            [$orig, '/from \S*\.outbound\.protection\.outlook\.com \(\S+\.outbound\.protection\.outlook\.com[ )]/'],
            [$orig, '/from \S*\.(?:eur|nam)prd\d+\.prod\.outlook\.com \([0-9a-fA-F.:]+\)/'],
            [$ip, '/from \S*\.hotmail\.com \(\[' . $v4 . '\][ ):]/'],
            [$ip, '/from \S+ by \S+\.hotmail(?:\.msn)?\.com with HTTP;/'],
            [$ip, '/from \[66\.218\.\S+\] by \S+\.yahoo\.com/'],
        ];
        foreach ($genuine as [$condition, $pattern]) {
            if ($condition && preg_match($pattern, $received) === 1) {
                return '';
            }
        }
        if (preg_match('/(?:from |HELO |helo=)\S*hotmail\.com\b/', $received) === 1) {
            return 'forged';
        }

        return preg_match('/\bhotmail\.com$/i', self::fromAddress($c)) === 1 ? 'missing' : '';
    }

    public static function forgedEudoramail(MessageContext $c): bool
    {
        if (preg_match('/\beudoramail\.com$/i', self::fromAddress($c)) !== 1 || self::gatedThroughHeaderRemover($c)) {
            return false;
        }

        return !(preg_match('/by \S*whowhere\.com;/', self::received($c)) === 1
            && self::isIpText(self::header($c, 'X-Sender-Ip')));
    }

    public static function forgedYahoo(MessageContext $c): bool
    {
        $from = self::fromAddress($c);
        if (preg_match('/\byahoo\.com$/i', $from) !== 1 || self::gatedThroughHeaderRemover($c)) {
            return false;
        }
        $received = self::received($c);
        if (self::header($c, 'Resent-From') !== '' && self::header($c, 'Resent-To') !== '') {
            $received = self::header($c, 'X-Received') ?: $received;
        }
        foreach (self::trusted($c) as $relay) {
            if (str_ends_with($relay['rdns'], '.yahoo.com')) {
                return false;
            }
        }
        if (str_ends_with(self::untrusted($c)[0]['rdns'] ?? '', '.yahoo.com')) {
            return false;
        }
        $genuine = [
            '/by web\S+\.mail\S*\.yahoo\.com via HTTP/',
            '/by sonic\S+\.consmr\.mail\S*\.yahoo\.com with HTTP/',
            '/by smtp\S+\.yahoo\.com with SMTP/',
            '/from \[[0-9a-fA-F.:]+\] by \S+\.(?:groups|scd|dcn)\.yahoo\.com with NNFMP/',
            '/by \w+\.\w+\.yahoo\.com \(\d+\.\d+\.\d+\/\d+\.\d+\.\d+\)(?: with ESMTP)? id \w+/',
        ];
        foreach ($genuine as $pattern) {
            if (preg_match($pattern, $received) === 1) {
                return false;
            }
        }

        return !(preg_match('/\bmailer\d+\.bulk\.scd\.yahoo\.com\b/', $received) === 1
            && preg_match('/@reply\.yahoo\.com$/i', $from) === 1);
    }

    public static function forgedGmail(MessageContext $c): bool
    {
        if (preg_match('/\bgmail\.com$/i', self::fromAddress($c)) !== 1) {
            return false;
        }
        $xReceived = self::header($c, 'X-Received');

        return preg_match('/by 10\.\S+ with SMTP id \S+/', $xReceived) !== 1
            && preg_match('/by 2002:a\w{1,2}:\w+:\S+ with SMTP id \S+/', $xReceived) !== 1
            && preg_match('/by smtp\.googlemail\.com with ESMTPSA id \S+/', self::received($c)) !== 1
            && !(strlen(self::header($c, 'X-Gm-Message-State')) >= 60 && strlen(self::header($c, 'X-Google-Smtp-Source')) >= 60);
    }

    public static function forgedJuno(MessageContext $c): bool
    {
        if (preg_match('/\bjuno\.com$/i', self::fromAddress($c)) !== 1 || self::gatedThroughHeaderRemover($c)) {
            return false;
        }
        $origin = self::header($c, 'X-Originating-IP');
        if ($origin === '') {
            // Without X-Originating-IP the origin is never proven (as in the original).
            return true;
        }
        $received = implode("\n", $c->rawValues('received'));
        $viaJuno = preg_match('/^(?>.*?from)(?>.*?\b(?:juno|untd)\.com)(?>.*?[\[(]\d{1,3}(?:\.\d{1,3}){3}[\])]).*by/m', $received) === 1
            || preg_match('/ cookie\.(?:juno|untd)\.com /', $received) === 1;

        return !$viaJuno || !str_contains(self::header($c, 'X-Mailer'), 'Juno ');
    }

    public static function fakeAolRelay(MessageContext $c): bool
    {
        $received = self::received($c);

        return preg_match('/ rly-[a-z][a-z]\d\d\./i', $received) === 1
            && preg_match('/\/AOL-\d+\.\d+\.\d+\)/', $received) !== 1
            && preg_match('/ESMTP id (?:RELAY|MAILRELAY|MAILIN)/', $received) !== 1;
    }

    public static function numericHelo(MessageContext $c): bool
    {
        foreach (self::untrusted($c) as $relay) {
            if (self::isPublicV4($relay['helo'])) {
                return true;
            }
        }

        return false;
    }

    public static function heloIpMismatch(MessageContext $c): bool
    {
        foreach (self::untrusted($c) as $relay) {
            if (self::isPublicV4($relay['helo']) && self::isPublicV4($relay['ip']) && $relay['helo'] !== $relay['ip']
                && !str_starts_with($relay['ip'], substr($relay['helo'], 0, (int) strrpos($relay['helo'], '.') + 1))) {
                return true;
            }
        }

        return false;
    }

    /** @return array{from:int,ip:int} number of breaks in the delivery chain */
    public static function forgedReceived(MessageContext $c): array
    {
        $relays = self::untrusted($c);
        $domain = static fn(string $host): string => filter_var($host, FILTER_VALIDATE_IP) !== false || !str_contains($host, '.')
            ? strtolower($host) : MessageContext::orgDomain($host);
        $isDomain = static fn(string $d): bool => preg_match('/^\w[\w.-]+\.\w+$/', $d) === 1;
        $from = array_map(static fn(array $r): string => $domain($r['rdns']), $relays);
        $result = ['from' => 0, 'ip' => 0];

        foreach ($relays as $i => $relay) {
            $by = $domain($relay['by']);
            if (!$isDomain($by)) {
                continue;
            }
            if (preg_match('/^localhost(?:\.localdomain)?$/', $from[$i]) === 1 && $relay['ip'] === '127.0.0.1') {
                $from[$i] = '';
            }
            $helo = $relay['helo'];
            if (self::isPublicV4($helo) && filter_var($relay['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false
                && array_slice(explode('.', $helo), 0, 2) !== array_slice(explode('.', $relay['ip']), 0, 2)) {
                $result['ip']++;
            }
            $previous = $i > 0 ? $from[$i - 1] : '';
            if ($isDomain($previous) && $by !== $previous && !($by === 'msn.com' && $previous === 'hotmail.com')) {
                $result['from']++;
            }
        }

        return $result;
    }

    public static function noRdnsDotcomHelo(MessageContext $c): bool
    {
        foreach (self::untrusted($c) as $relay) {
            if ($relay['rdns'] === '' && preg_match('/(?:\.|^)(?:lycos\.com|lycos\.co\.uk|hotmail\.com|localhost\.com|excite\.com|caramail\.com|cs\.com|aol\.com|msn\.com|yahoo\.com|drizzle\.com)$/i', $relay['helo']) === 1) {
                return true;
            }
        }

        return false;
    }

    public static function senderNoReverse(MessageContext $c): bool
    {
        $relays = self::untrusted($c);
        $last = end($relays);

        // As in the original: the first sender of the chain has a reverse name.
        return $last !== false && str_contains($last['rdns'], '.')
            && filter_var($last['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    }

    public static function fromDomainInReceived(MessageContext $c, string $domain, string $desired): bool
    {
        if ($domain === '' || preg_match('/\b' . preg_quote($domain, '/') . '/i', self::fromAddress($c)) !== 1) {
            return false;
        }
        $pattern = '/\b' . preg_quote($domain, '/') . '$/';
        $found = false;
        foreach ($c->relays()['all'] as $relay) {
            if (preg_match($pattern, $relay['rdns']) === 1 && preg_match($pattern, $relay['by']) === 1) {
                $found = true;
                break;
            }
        }

        return $found === ($desired === 'true');
    }

    public static function illegalChars(MessageContext $c, string $header, float $ratio, int $count): bool
    {
        $header = preg_replace('/:raw$/', '', $header) ?? $header;
        $value = implode("\n", $c->get($header . ':raw'));
        if (trim($value) === '') {
            return false;
        }
        if (preg_match('/[^\x00-\x7f]/', $value) === 1 && mb_check_encoding($value, 'UTF-8')
            && preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f]/', $value) !== 1) {
            return false;
        }
        $illegal = (int) preg_match_all('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\xff]/', $value);
        $illegal += substr_count(preg_replace('/\r?\n/', '', $value) ?? $value, "\r");
        if ($illegal > 0 && strtolower($header) === 'subject' && preg_match_all('/[\xa2\xa3\xae]/', $value) === 1) {
            $illegal--;
        }

        return $illegal / strlen($value) >= $ratio && $illegal >= $count;
    }

    public static function differentFromDomains(MessageContext $c): bool
    {
        $domain = static function (string $address): string {
            $at = strrpos($address, '@');
            $host = $at === false ? '' : strtolower(substr($address, $at + 1));

            return preg_replace('/^.+\.([^.]+\.[^.]+)$/', '$1', $host) ?? $host;
        };
        $from = $domain(self::fromAddress($c));
        $envelope = $domain($c->envelopeFrom());

        return $from !== '' && $envelope !== '' && $from !== $envelope;
    }

    /** Link points to a bare IP while the anchor text pretends "https:". */
    public static function httpsIpMismatch(MessageContext $c): bool
    {
        foreach ($c->html() as $html) {
            foreach ($html['uri_detail'] ?? [] as $uri => $detail) {
                if (preg_match('%^https?:/*(?:[^@/]+@)?\d+\.\d+\.\d+\.\d+%i', (string) $uri) !== 1) {
                    continue;
                }
                foreach ($detail['anchor_text'] ?? [] as $text) {
                    if (preg_match('%^https:/*(?:[^@/]+@)?\d+\.\d+\.\d+\.\d+%i', $text) !== 1 && stripos($text, 'https:') !== false) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * How far do the text and HTML versions of a multipart/alternative differ?
     *
     * @return array{diff:float,html:int,text:int}
     */
    public static function alternativeDifference(MessageContext $c): array
    {
        $result = ['diff' => 0.0, 'html' => 0, 'text' => 0];
        $parts = $c->parts();
        $types = array_column($parts, 'type');
        if ($types === ['multipart/alternative', 'text/html', 'text/calendar']) {
            return $result;
        }
        $words = static function (string $text): array {
            $tokens = preg_split('/\s+/', $text, -1, PREG_SPLIT_NO_EMPTY) ?: [];

            return array_count_values(preg_grep('/[\p{L}\p{N}_]/u', array_filter($tokens, static fn(string $t): bool => mb_check_encoding($t, 'UTF-8'))) ?: []);
        };

        foreach ($parts as $i => $part) {
            if ($part['type'] !== 'multipart/alternative') {
                continue;
            }
            $html = $text = [];
            for ($j = $i + 1; $j < count($parts) && $parts[$j]['depth'] > $part['depth']; $j++) {
                $child = $parts[$j];
                if (!str_starts_with($child['type'], 'text/')) {
                    continue;
                }
                if ($child['type'] === 'text/html') {
                    $found = $words((string) (HtmlMetrics::analyze(substr($child['decoded'], 0, 100000))['rendered_text'] ?? ''));
                    if ($found === [] && $html === [] && stripos($child['decoded'], '<img') !== false) {
                        $found = ["\n" => 1];
                    }
                    foreach ($found as $word => $n) {
                        $html[$word] = ($html[$word] ?? 0) + $n;
                    }
                } else {
                    foreach ($words($child['decoded']) as $word => $n) {
                        $text[$word] = ($text[$word] ?? 0) + $n;
                    }
                }
            }
            $original = count($html);
            if ($original === 0) {
                continue;
            }
            $result['html'] = $original;
            $result['text'] = count($text);
            $left = 0;
            foreach ($html as $word => $n) {
                if (($text[$word] ?? 0) < $n) {
                    $left++;
                }
            }
            $result['diff'] = max($result['diff'], (float) ($left / $original * 100));
        }

        return $result;
    }

    /** Mailing lists and services that remove Received lines. */
    private static function gatedThroughHeaderRemover(MessageContext $c): bool
    {
        if ($c->rawValues('received') === []) {
            return true;
        }
        if (preg_match('/^contact \S[^\s@]*@\S+; run by ezmlm$/m', self::header($c, 'Mailing-List')) === 1
            && preg_match('/^mailing list \S+@\S+/m', self::header($c, 'Delivered-To')) === 1
            && preg_match('/qmail \d+ invoked (?:from network|by .{3,20})\); \d+ ... \d+/', self::received($c)) === 1) {
            return true;
        }

        return preg_match('/from groups\.msn\.com \(\S+\.msn\.com /', self::received($c)) === 1;
    }

    private static function header(MessageContext $c, string $name): string
    {
        return implode("\n", $c->rawValues($name));
    }

    private static function received(MessageContext $c): string
    {
        return preg_replace('/\s+/', ' ', self::header($c, 'received')) ?? '';
    }

    private static function fromAddress(MessageContext $c): string
    {
        return (string) ($c->get('From:addr')[0] ?? '');
    }

    private static function isIpText(string $value): bool
    {
        return preg_match('/\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f]*:[0-9a-f:]*/i', $value) === 1;
    }

    private static function isPublicV4(string $value): bool
    {
        return filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    }

    /** @return array<int,array<string,string>> handovers from outside */
    private static function untrusted(MessageContext $c): array
    {
        return $c->relays()['external'];
    }

    /** @return array<int,array<string,string>> handovers within one's own provider */
    private static function trusted(MessageContext $c): array
    {
        $relays = $c->relays();

        return array_slice($relays['all'], 0, count($relays['all']) - count($relays['external']));
    }
}
