<?php

declare(strict_types=1);

namespace App\Spam\SA;

use App\Imap\HeaderParser;
use App\Imap\MimeParser;
use App\Imap\NormalizedMessage;

/**
 * Prepares a message the way the SpamAssassin rules expect it
 * (modelled on Mail::SpamAssassin::Message and PerMsgStatus::get).
 *
 * body    = subject + visible text of all text parts, one line per paragraph
 * rawbody = decoded text parts including HTML
 * full    = unchanged message
 * uri     = all addresses from text and HTML
 */
final class MessageContext
{
    /** Upper limit per text part, so that large mails do not slow down the regex check. */
    private const BODY_PART_LIMIT = 50000;
    private const RAWBODY_PART_LIMIT = 100000;
    private const LINE_LENGTH = 2048;
    private const MAX_DEPTH = 20;
    private const MAX_PARTS = 100;
    private const MAX_URIS = 500;

    /** @var array<int,array{0:string,1:string}> name (original spelling) and unfolded raw value */
    private array $headers = [];

    /** @var array<string,array<int,string>> */
    private array $headerIndex = [];

    /** @var array<int,array{headers:array<string,array<int,string>>,type:string,cte:string,disposition:string,charset:string,leaf:bool,encoded:string,decoded:string}> */
    private array $parts = [];

    private int $pristineBodyLength = 0;

    private bool $missingBoundary = false;

    /** @var array<string,bool> anomalies found while splitting (as check_msg_parse_flags) */
    private array $parseFlags = [];

    /** @var array<int,string>|null */
    private ?array $body = null;

    /** @var array<int,string>|null */
    private ?array $rawbody = null;

    /** @var array<int,string>|null */
    private ?array $uris = null;

    /** @var array<int,array<string,mixed>>|null */
    private ?array $html = null;

    /** @var array{external:array<int,array<string,string>>,all:array<int,array<string,string>>}|null */
    private ?array $relays = null;

    /** @var array<string,mixed>|null */
    private ?array $mimeStatus = null;

    public function __construct(private readonly string $raw)
    {
        [$head, $body] = self::splitHead($raw);
        $this->headers = self::parseHeaderBlock($head);
        foreach ($this->headers as [$name, $value]) {
            $this->headerIndex[strtolower($name)][] = $value;
        }
        $this->pristineBodyLength = strlen($body);
        $this->inspectHead($head, preg_match('/\r?\n\r?\n/', $raw) === 1);
        $this->walk($this->headerIndex, $body, 0);
    }

    public function parseFlag(string $name): bool
    {
        return $this->parseFlags[$name] ?? false;
    }

    private function inspectHead(string $head, bool $separated): void
    {
        if ($head !== '' && !$separated) {
            $this->parseFlags['missing_head_body_separator'] = true;
        }
        $errors = 0;
        foreach (preg_split('/\r\n|\n|\r/', $head) ?: [] as $i => $line) {
            if ($line === '' || $line[0] === ' ' || $line[0] === "\t" || ($i === 0 && str_starts_with($line, 'From '))
                || preg_match('/^[!-9;-~]+[ \t]*:/', $line) === 1) {
                continue;
            }
            if (str_starts_with($line, '--') || ++$errors > 3) {
                $this->parseFlags['missing_head_body_separator'] = true;
                break;
            }
        }
        foreach ($this->headers as [$name, $value]) {
            if (strlen($name) > 256 || strlen($value) > 8192) {
                $this->parseFlags['truncated_header'] = true;
                if (stripos($name, 'content-') === 0) {
                    $this->parseFlags['mime_header_truncated'] = true;
                }
            }
        }
    }

    public static function fromMessage(NormalizedMessage $m): self
    {
        return new self($m->raw !== '' ? $m->raw : self::synthesize($m));
    }

    /**
     * Rebuilds a message from the normalised fields if the raw data is not available
     * (e.g. because the mail is too large).
     */
    private static function synthesize(NormalizedMessage $m): string
    {
        $headers = $m->headers;
        foreach (['subject' => $m->subject, 'from' => $m->from, 'date' => $m->date] as $name => $value) {
            if (!isset($headers[$name]) && $value !== '') {
                $headers[$name] = $value;
            }
        }

        $plain = $m->rawBody !== '' ? $m->rawBody : ($m->rawHtml === '' ? $m->text : '');
        $out = '';
        foreach ($headers as $name => $values) {
            if (in_array($name, ['content-type', 'content-transfer-encoding'], true)) {
                continue;
            }
            foreach ((array) $values as $value) {
                $out .= ucwords($name, '-') . ': ' . str_replace(["\r", "\n"], ' ', (string) $value) . "\n";
            }
        }

        if ($m->rawHtml !== '' && $plain !== '') {
            $b = 'sa-' . md5($plain);

            return $out . "Content-Type: multipart/alternative; boundary=\"$b\"\n\n"
                . "--$b\nContent-Type: text/plain; charset=UTF-8\n\n$plain\n"
                . "--$b\nContent-Type: text/html; charset=UTF-8\n\n{$m->rawHtml}\n--$b--\n";
        }
        $type = $m->rawHtml !== '' ? 'text/html' : 'text/plain';

        return $out . "Content-Type: $type; charset=UTF-8\n\n" . ($m->rawHtml !== '' ? $m->rawHtml : $plain);
    }

    /** @return array{0:string,1:string} */
    private static function splitHead(string $part): array
    {
        if (preg_match('/\A\r?\n/', $part) === 1) {
            return ['', (string) preg_replace('/\A\r?\n/', '', $part)];
        }
        $split = preg_split('/\r?\n\r?\n/', $part, 2) ?: [''];

        return [$split[0], $split[1] ?? ''];
    }

    /** @return array<int,array{0:string,1:string}> */
    private static function parseHeaderBlock(string $head): array
    {
        $headers = [];
        foreach (preg_split('/\r\n|\n|\r/', $head) ?: [] as $line) {
            if ($line !== '' && ($line[0] === ' ' || $line[0] === "\t")) {
                if ($headers !== []) {
                    $headers[count($headers) - 1][1] .= ' ' . trim($line);
                }
                continue;
            }
            if (preg_match('/^([!-9;-~]+)[ \t]*:[ \t]*(.*)$/s', $line, $m) === 1) {
                $headers[] = [$m[1], rtrim($m[2])];
            }
        }

        return $headers;
    }

    /** @param array<string,array<int,string>> $headers */
    private function walk(array $headers, string $body, int $depth): void
    {
        if (count($this->parts) >= self::MAX_PARTS) {
            return;
        }
        $contentType = $headers['content-type'][0] ?? 'text/plain';
        $type = strtolower(trim(explode(';', $contentType)[0]));
        if (!str_contains($type, '/')) {
            $type = 'text/plain';
        }
        $part = [
            'headers'     => $headers,
            'type'        => $type,
            'cte'         => strtolower(trim($headers['content-transfer-encoding'][0] ?? '')),
            'disposition' => strtolower(trim($headers['content-disposition'][0] ?? '')),
            'charset'     => strtolower(self::parameter($contentType, 'charset')),
            'leaf'        => true,
            'depth'       => $depth,
            'encoded'     => '',
            'decoded'     => '',
        ];

        $boundary = str_starts_with($type, 'multipart/') ? self::parameter($contentType, 'boundary') : '';
        if ($boundary !== '' && $depth < self::MAX_DEPTH) {
            $part['leaf'] = false;
            $this->parts[] = $part;
            $delimiter = '/(?:^|\r?\n)--' . preg_quote($boundary, '/') . '(--)?[ \t]*(?=\r?\n|$)/';
            $segments = preg_split($delimiter, $body, -1, PREG_SPLIT_DELIM_CAPTURE) ?: [];
            $closed = false;
            for ($i = 1, $count = count($segments); $i < $count; $i++) {
                if ($segments[$i] === '--') {
                    $closed = true;
                    // Text after the closing delimiter that contains more than dots
                    if (preg_match('/[^\s.]/', implode('', array_slice($segments, $i + 1))) === 1) {
                        $this->parseFlags['mime_epilogue_exists'] = true;
                    }
                    break;
                }
                $segment = (string) preg_replace('/\A\r?\n/', '', $segments[$i]);
                if ($i === 1 && $segment !== '' && preg_match('/\A[!-9;-~]+:/', $segment) !== 1) {
                    $this->parseFlags['missing_mime_headers'] = true;
                }
                [$h, $b] = self::splitHead($segment);
                if (preg_match('/^(?![!-9;-~]+[ \t]*:|[ \t]|\r?$)/m', rtrim($h)) === 1) {
                    $this->parseFlags['missing_mime_head_body_separator'] = true;
                }
                $sub = [];
                foreach (self::parseHeaderBlock($h) as [$name, $value]) {
                    $sub[strtolower($name)][] = $value;
                }
                $this->walk($sub, $b, $depth + 1);
            }
            if (!$closed) {
                $this->missingBoundary = true;
            }

            return;
        }

        if (str_starts_with($type, 'text/') || str_starts_with($type, 'message/')) {
            $encoded = substr($body, 0, self::RAWBODY_PART_LIMIT * 2);
            $decoded = match (true) {
                str_contains($part['cte'], 'base64') => (string) base64_decode($encoded, false),
                str_contains($part['cte'], 'quoted-printable') => quoted_printable_decode($encoded),
                default => $encoded,
            };
            $part['encoded'] = $encoded;
            $part['decoded'] = MimeParser::toUtf8(substr($decoded, 0, self::RAWBODY_PART_LIMIT), $part['charset']);
        }
        $this->parts[] = $part;
    }

    private static function parameter(string $header, string $name): string
    {
        return preg_match('/;\s*' . $name . '\s*=\s*(?:"([^"]*)"|([^;\s]+))/i', $header, $m) === 1
            ? ($m[1] !== '' ? $m[1] : ($m[2] ?? ''))
            : '';
    }

    public function raw(): string
    {
        return $this->raw;
    }

    public function pristineBodyLength(): int
    {
        return $this->pristineBodyLength;
    }

    // ---------- Headers ----------

    /** @return array<int,string> raw values in order of occurrence */
    public function rawValues(string $name): array
    {
        return $this->headerIndex[strtolower($name)] ?? [];
    }

    /** @return array<int,string> MIME-decoded values */
    public function values(string $name): array
    {
        return array_map(HeaderParser::decodeValue(...), $this->rawValues($name));
    }

    public function first(string $name): string
    {
        return $this->values($name)[0] ?? '';
    }

    /**
     * Header access as PerMsgStatus::get, e.g. "From:addr", "ALL", "MESSAGEID",
     * "X-Spam-Relays-External".
     *
     * @return array<int,string>
     */
    public function get(string $request): array
    {
        $mods = explode(':', $request);
        $name = (string) array_shift($mods);
        $mods = array_map('strtolower', $mods);
        $raw = in_array('raw', $mods, true);
        $lc = strtolower($name);

        $values = match (true) {
            // As in the original, the spelling counts with ALL and MESSAGEID:
            // "exists:MessageID" means a header of that name.
            $name === 'ALL', str_starts_with($name, 'ALL-') => [$this->allHeaders($raw)],
            $lc === 'tocc' => array_merge($this->pick('to', $raw), $this->pick('cc', $raw)),
            $name === 'MESSAGEID' => array_values(array_filter(array_merge(
                $this->pick('x-message-id', $raw),
                $this->pick('resent-message-id', $raw),
                $this->pick('x-original-message-id', $raw),
                $this->pick('message-id', $raw),
            ), static fn(string $v): bool => $v !== '')),
            $lc === 'envelopefrom' => array_values(array_filter([$this->envelopeFrom()])),
            $lc === 'x-spam-relays-external', $lc === 'x-spam-relays-untrusted' => [$this->relayString($this->relays()['external'])],
            $lc === 'x-spam-relays-internal', $lc === 'x-spam-relays-trusted' => [$this->relayString(array_slice(
                $this->relays()['all'],
                0,
                count($this->relays()['all']) - count($this->relays()['external'])
            ))],
            // Addresses are read from the raw value, otherwise commas in the name would split the list.
            default => $this->pick($lc, $raw || in_array('addr', $mods, true) || in_array('name', $mods, true)),
        };

        if (in_array('first', $mods, true)) {
            $values = array_slice($values, 0, 1);
        } elseif (in_array('last', $mods, true)) {
            $values = array_slice($values, -1);
        }

        if (in_array('addr', $mods, true) || in_array('name', $mods, true)) {
            $wantName = in_array('name', $mods, true);
            $out = [];
            foreach ($values as $value) {
                foreach (self::parseAddresses($value) as $address) {
                    $item = $wantName ? $address['name'] : $address['addr'];
                    if ($item !== '') {
                        $out[] = $wantName && !$raw ? trim(HeaderParser::decodeValue($item), "' \t") : $item;
                    }
                }
            }
            $values = $out;
        }

        if (in_array('domain', $mods, true) || in_array('host', $mods, true)) {
            $domain = in_array('domain', $mods, true);
            $out = [];
            foreach ($values as $value) {
                if (preg_match('/@([A-Za-z0-9._-]+)/', $value, $m) === 1
                    || preg_match('/\b((?:[A-Za-z0-9_-]+\.)+[A-Za-z]{2,})\b/', $value, $m) === 1) {
                    $host = strtolower(rtrim($m[1], '.'));
                    $out[] = $domain ? self::orgDomain($host) : $host;
                }
            }
            $values = $out;
        }

        if (in_array('ip', $mods, true) || in_array('revip', $mods, true)) {
            $out = [];
            foreach ($values as $value) {
                if (preg_match('/(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/', $value, $m) === 1) {
                    $out[] = in_array('revip', $mods, true) ? implode('.', array_reverse(explode('.', $m[1]))) : $m[1];
                }
            }
            $values = $out;
        }

        return $values;
    }

    /** @return array<int,string> */
    private function pick(string $name, bool $raw): array
    {
        return $raw ? $this->rawValues($name) : $this->values($name);
    }

    private function allHeaders(bool $raw): string
    {
        $out = '';
        foreach ($this->headers as [$name, $value]) {
            $out .= $name . ': ' . ($raw ? $value : HeaderParser::decodeValue($value)) . "\n";
        }

        return $out;
    }

    /** @return array<int,array{addr:string,name:string}> */
    public static function parseAddresses(string $value): array
    {
        $out = [];
        preg_match_all('/(?:"(?:\\\\.|[^"\\\\])*"|<[^>]*>|\([^)]*\)|[^,"<(]|["<(])+/', $value, $items);
        foreach ($items[0] as $item) {
            $item = trim($item);
            if ($item === '') {
                continue;
            }
            if (preg_match('/^(.*?)<\s*([^<>]*)>/s', $item, $m) === 1) {
                $out[] = ['addr' => trim($m[2]), 'name' => trim(trim($m[1]), '"')];
            } elseif (preg_match('/[^\s()<>"]+@[^\s()<>"]+/', $item, $m) === 1) {
                $name = preg_match('/\(([^)]*)\)/', $item, $c) === 1 ? trim($c[1]) : '';
                $out[] = ['addr' => $m[0], 'name' => $name];
            } else {
                $out[] = ['addr' => '', 'name' => trim($item, '" ')];
            }
        }

        return $out;
    }

    public function envelopeFrom(): string
    {
        foreach (['x-envelope-from', 'envelope-sender', 'return-path'] as $name) {
            foreach ($this->rawValues($name) as $value) {
                $addr = self::parseAddresses($value)[0]['addr'] ?? '';
                if ($addr !== '') {
                    return strtolower($addr);
                }
            }
        }
        foreach ($this->relays()['external'] as $relay) {
            if ($relay['envfrom'] !== '') {
                return strtolower($relay['envfrom']);
            }
            break;
        }

        return '';
    }

    // ---------- Authentication-Results ----------

    /**
     * The Authentication-Results header to be evaluated. If the identifier of one's
     * own provider is known, only a header with that identifier counts, otherwise
     * the topmost one.
     */
    public function authResults(string $servId = ''): string
    {
        foreach ($this->rawValues('authentication-results') as $value) {
            if ($servId === '' || self::authServId($value) === strtolower($servId)) {
                return strtolower($value);
            }
        }

        return '';
    }

    /**
     * Is the header certainly from one's own server? Yes, if the identifier is
     * configured and matches, or if it stands above the handover from outside:
     * servers put their headers at the top, everything below may have been sent
     * along by the sender.
     */
    public function authResultsProven(string $servId = ''): bool
    {
        if ($servId !== '') {
            return $this->authResults($servId) !== '';
        }
        $found = false;
        foreach ($this->headers as [$name, $value]) {
            $name = strtolower($name);
            if ($name === 'authentication-results') {
                $found = true;
                continue;
            }
            if ($name !== 'received' || stripos(ltrim($value), 'from ') !== 0) {
                continue;
            }
            $relay = self::parseReceived(trim($value));
            if ($relay === null) {
                return false;
            }
            $public = filter_var($relay['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
            if ($public && ($relay['rdns'] === '' || self::orgDomain($relay['rdns']) !== self::orgDomain($relay['by']))) {
                // First handover from outside: the header must have stood above it.
                return $found;
            }
        }

        return false;
    }

    private static function authServId(string $value): string
    {
        return strtolower((string) strtok(ltrim($value), "; \t"));
    }

    // ---------- Received headers ----------

    /** @return array{external:array<int,array<string,string>>,all:array<int,array<string,string>>} */
    public function relays(): array
    {
        if ($this->relays !== null) {
            return $this->relays;
        }
        $all = [];
        foreach ($this->rawValues('received') as $value) {
            $relay = self::parseReceived($value);
            if ($relay !== null) {
                $all[] = $relay;
            }
        }

        // Handovers within one's own provider count as internal: private addresses and
        // hops where sender and receiver belong to the same organisation.
        $external = [];
        foreach ($all as $i => $relay) {
            $public = filter_var($relay['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
            if (!$public) {
                continue;
            }
            $sameOrg = $relay['rdns'] !== '' && self::orgDomain($relay['rdns']) === self::orgDomain($relay['by']);
            if ($sameOrg && $i < count($all) - 1) {
                continue;
            }
            $external = array_slice($all, $i);
            break;
        }

        return $this->relays = ['external' => $external, 'all' => $all];
    }

    /** @return array<string,string>|null */
    private static function parseReceived(string $value): ?array
    {
        $value = (string) preg_replace('/\s+/', ' ', $value);
        if (preg_match('/^from (\S+)(.*?)(?: by (\S+)(.*))?$/i', $value, $m) !== 1) {
            return null;
        }
        $token = $m[1];
        $from = $m[2];
        $by = rtrim($m[3] ?? '', ';');
        $rest = $m[4] ?? '';
        $ipPattern = '(\d{1,3}(?:\.\d{1,3}){3}|(?:IPv6:)?[0-9a-fA-F]*:[0-9a-fA-F:]+)';

        if (preg_match('/\[' . $ipPattern . '\]/', $from, $ip) !== 1
            && preg_match('/\(' . $ipPattern . '\)/', $from, $ip) !== 1
            && preg_match('/^\[' . $ipPattern . '\]$/', $token, $ip) !== 1
            && preg_match('/ - ' . $ipPattern . '\b/', $from, $ip) !== 1) {
            return null;
        }
        $ip = (string) preg_replace('/^IPv6:/i', '', $ip[1]);

        $rdns = '';
        if (preg_match('/\((?:[^\s()\[\]@]*@)?([A-Za-z0-9._-]+\.[A-Za-z]{2,})\.? ?\[/', $from, $r) === 1) {
            $rdns = strtolower($r[1]);
        }
        $helo = trim($token, '[]');
        if (preg_match('/\bhelo[= ]([^\s()\[\]]+)/i', $from, $h) === 1) {
            // Exim and qmail: the first name is the reverse name, HELO is given separately.
            if ($rdns === '' && preg_match('/^[A-Za-z0-9._-]+\.[A-Za-z]{2,}$/', $token) === 1) {
                $rdns = strtolower($token);
            }
            $helo = trim($h[1], '[]');
        }

        return [
            'ip'      => $ip,
            'rdns'    => $rdns,
            'helo'    => $helo,
            'by'      => strtolower($by),
            'ident'   => '',
            'envfrom' => preg_match('/envelope-(?:from|sender)[ =]<?([^\s<>;)]+@[^\s<>;)]+)/i', $from . $rest, $e) === 1 ? $e[1] : '',
            'id'      => preg_match('/\bid <?([^\s>;]+)/i', $rest, $d) === 1 ? $d[1] : '',
            'auth'    => preg_match('/\bwith (ESMTPS?A|LMTPS?A)\b/i', $rest, $a) === 1 ? strtoupper($a[1]) : '',
        ];
    }

    /** @param array<int,array<string,string>> $relays */
    private function relayString(array $relays): string
    {
        return implode(' ', array_map(
            static fn(array $r): string => "[ ip={$r['ip']} rdns={$r['rdns']} helo={$r['helo']} by={$r['by']} ident={$r['ident']} envfrom={$r['envfrom']} intl=0 id={$r['id']} auth={$r['auth']} msa=0 ]",
            $relays
        ));
    }

    public static function orgDomain(string $host): string
    {
        $labels = explode('.', strtolower(rtrim($host, '.')));
        $take = count($labels) > 2 && strlen($labels[count($labels) - 1]) === 2
            && in_array($labels[count($labels) - 2], ['co', 'com', 'net', 'org', 'ac', 'gov', 'edu'], true) ? 3 : 2;

        return implode('.', array_slice($labels, -$take));
    }

    // ---------- Content ----------

    /** @return array<int,array<string,mixed>> */
    public function parts(): array
    {
        return $this->parts;
    }

    private static function isAttachedText(array $part): bool
    {
        return str_starts_with($part['disposition'], 'attachment') && in_array($part['type'], ['text/plain', 'text/html'], true);
    }

    private static function looksLikeHtml(array $part): bool
    {
        return $part['type'] === 'text/html'
            || ($part['type'] === 'text/plain' && preg_match('/\A\s*<(?:!doctype html|html|head|body)\b/i', $part['decoded']) === 1);
    }

    /** @return array<int,array<string,mixed>> analysis per HTML part */
    public function html(): array
    {
        if ($this->html === null) {
            $this->html = [];
            foreach ($this->parts as $part) {
                if ($part['leaf'] && $part['decoded'] !== '' && self::looksLikeHtml($part) && !self::isAttachedText($part)) {
                    $this->html[] = HtmlMetrics::analyze(substr($part['decoded'], 0, self::BODY_PART_LIMIT * 2));
                }
            }
        }

        return $this->html;
    }

    /** @return array<int,string> rendered text, the first line is the subject */
    public function body(): array
    {
        if ($this->body !== null) {
            return $this->body;
        }
        $rendered = [];
        $htmlIndex = 0;
        foreach ($this->parts as $part) {
            if (!$part['leaf'] || !str_starts_with($part['type'], 'text/') || $part['type'] === 'text/calendar'
                || self::isAttachedText($part) || $part['decoded'] === '') {
                continue;
            }
            $text = self::looksLikeHtml($part)
                ? (string) ($this->html()[$htmlIndex++]['rendered_text'] ?? '')
                : str_replace("\r\n", "\n", $part['decoded']);
            $rendered[] = substr($text, 0, self::BODY_PART_LIMIT);
        }

        $text = implode("\x00", $rendered);
        $text = preg_replace('/\n+\s*\n+/', "\x00", $text) ?? $text;
        $text = preg_replace('/\s+/u', ' ', $text) ?? preg_replace('/\s+/', ' ', $text) ?? $text;
        $text = str_replace("\x00", "\n", $text);
        $subject = $this->first('subject');

        return $this->body = self::splitLines($subject . "\n" . $text);
    }

    /** @return array<int,string> decoded text parts */
    public function rawbody(): array
    {
        if ($this->rawbody === null) {
            $this->rawbody = [];
            foreach ($this->parts as $part) {
                if ($part['leaf'] && $part['type'] !== 'text/calendar' && $part['decoded'] !== '') {
                    foreach (self::splitParagraphs(str_replace("\r\n", "\n", $part['decoded'])) as $chunk) {
                        $this->rawbody[] = $chunk;
                    }
                }
            }
        }

        return $this->rawbody;
    }

    /** @return array<int,string> */
    private static function splitLines(string $text): array
    {
        $out = [];
        foreach (preg_split('/(?<=\n)/', $text, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $line) {
            while (strlen($line) > self::LINE_LENGTH) {
                $space = strrpos(substr($line, 0, self::LINE_LENGTH), ' ');
                $length = $space === false || $space === 0 ? self::LINE_LENGTH : $space + 1;
                $out[] = substr($line, 0, $length);
                $line = substr($line, $length);
            }
            $out[] = $line;
        }

        return $out;
    }

    /** @return array<int,string> */
    private static function splitParagraphs(string $text): array
    {
        $out = [];
        $length = strlen($text);
        for ($offset = 0; $length - $offset > 2 * self::LINE_LENGTH; $offset = $end + 1) {
            $end = null;
            foreach (["\n", '>', ' '] as $needle) {
                $pos = strpos($text, $needle, $offset + self::LINE_LENGTH);
                if ($pos !== false && $pos - $offset + 1 <= 2 * self::LINE_LENGTH) {
                    $end = $pos;
                    break;
                }
            }
            $end ??= $offset + self::LINE_LENGTH;
            $out[] = substr($text, $offset, $end - $offset + 1);
        }
        $out[] = substr($text, $offset);

        return $out;
    }

    /** @return array<int,string> addresses as in the original, additionally URL-decoded */
    public function uris(): array
    {
        if ($this->uris !== null) {
            return $this->uris;
        }
        $found = [];
        foreach ($this->html() as $html) {
            foreach (array_keys((array) ($html['uri_detail'] ?? [])) as $uri) {
                $found[] = (string) $uri;
            }
        }

        $pattern = '~(?:\b(?:https?|ftp)://|\bmailto:)[^\s<>"\'`{}|\\\\^]+|(?<![\w@./-])www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+[^\s<>"\'`{}|\\\\^]*|(?<![\w.+-])[\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}~i';
        foreach ($this->body() as $line) {
            if (preg_match_all($pattern, $line, $m) > 0) {
                foreach ($m[0] as $uri) {
                    $uri = rtrim($uri, '.,;:!?)]');
                    if (stripos($uri, 'www.') === 0) {
                        $uri = 'http://' . $uri;
                    } elseif (!str_contains($uri, '://') && stripos($uri, 'mailto:') !== 0) {
                        $uri = 'mailto:' . $uri;
                    }
                    $found[] = $uri;
                }
            }
        }

        $all = [];
        foreach ($found as $uri) {
            $uri = trim($uri);
            if ($uri === '') {
                continue;
            }
            $all[$uri] = true;
            if (str_contains($uri, '%')) {
                $all[rawurldecode($uri)] = true;
            }
            if (count($all) >= self::MAX_URIS) {
                break;
            }
        }

        return $this->uris = array_map('strval', array_keys($all));
    }

    /**
     * Figures on the MIME structure (modelled on Plugin::MIMEEval::_check_attachments).
     *
     * @return array<string,int|float>
     */
    public function mimeStatus(): array
    {
        if ($this->mimeStatus !== null) {
            return $this->mimeStatus;
        }
        $s = [
            'mime_base64_count' => 0, 'mime_base64_encoded_text' => 0, 'mime_body_html_count' => 0,
            'mime_body_text_count' => 0, 'mime_faraway_charset' => 0, 'mime_missing_boundary' => (int) $this->missingBoundary,
            'mime_multipart_alternative' => 0, 'mime_multipart_ratio' => 1.0, 'mime_qp_count' => 0,
            'mime_qp_long_line' => 0, 'mime_qp_ratio' => 0.0, 'mime_ascii_text_illegal' => 0, 'mime_text_unicode_ratio' => 0.0,
        ];
        $qpBytes = $qpCount = $normal = $unicode = 0;
        $sizes = [];

        foreach ($this->parts as $part) {
            $type = $part['type'];
            $cte = $part['cte'];
            if ($type === 'multipart/alternative') {
                $s['mime_multipart_alternative'] = 1;
            }
            $textual = str_starts_with($type, 'text');
            if (str_contains($cte, 'base64')) {
                $s['mime_base64_count']++;
                if ($textual && !str_starts_with($part['disposition'], 'attachment')) {
                    $s['mime_base64_encoded_text'] = 1;
                }
            }
            if ($type === 'text/html') {
                $s['mime_body_html_count']++;
            } elseif ($type === 'text/plain') {
                $s['mime_body_text_count']++;
            }
            if (!$part['leaf']) {
                continue;
            }
            $attachment = str_contains($part['disposition'], 'attachment');
            $size = 0;
            foreach (preg_split('/(?<=\n)/', $part['encoded']) ?: [] as $line) {
                $line = str_replace("\r\n", "\n", $line);
                if (!$attachment && ($type === 'text/plain' || $type === 'text/html')) {
                    $size += strlen($line);
                }
                if ($cte === 'quoted-printable') {
                    if (strlen($line) > 79) {
                        $s['mime_qp_long_line'] = 1;
                    }
                    $qpBytes += strlen($line);
                    if (str_contains($line, '=')) {
                        $n = (int) preg_match_all('/=(?:09|3[0-9ABCEF]|[2456][0-9A-F]|7[0-9A-E])/', $line);
                        if ($n > 0 && preg_match('/(?:=20|=09)+(?=\s*$)/', $line, $t) === 1) {
                            $n -= intdiv(strlen($t[0]), 3);
                        }
                        $qpCount += $n;
                    }
                }
                if ($type === 'text/plain' && ($part['charset'] === '' || $part['charset'] === 'us-ascii')
                    && preg_match('/[\x00\x80-\xff]|\r(?!\n)/', $line) === 1) {
                    $s['mime_ascii_text_illegal']++;
                }
                if ($type === 'text/plain' && in_array($cte, ['', '7bit', '8bit'], true)) {
                    $stripped = preg_replace('/&#x[0-9A-F]{4};/', '', $line, -1, $n) ?? $line;
                    $normal += strlen($stripped);
                    $unicode += $n;
                }
            }
            $sizes[] = [$type, $size];
        }

        if ($qpBytes > 0) {
            $s['mime_qp_ratio'] = $qpCount / $qpBytes;
            $s['mime_qp_count'] = $qpCount;
        }
        if ($normal > 0) {
            $s['mime_text_unicode_ratio'] = $unicode / $normal;
        }
        if ($s['mime_multipart_alternative'] === 1) {
            $last = [];
            foreach (array_reverse($sizes) as [$type, $size]) {
                $last[$type] ??= $size;
            }
            if (isset($last['text/plain'], $last['text/html']) && $last['text/html'] > 0) {
                $s['mime_multipart_ratio'] = $last['text/plain'] / $last['text/html'];
            }
        }

        return $this->mimeStatus = $s;
    }
}
