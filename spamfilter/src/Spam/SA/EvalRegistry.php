<?php

declare(strict_types=1);

namespace App\Spam\SA;

use App\Imap\NormalizedMessage;
use App\Spam\BayesBackend;

/**
 * Registry for SpamAssassin-compatible eval functions in pure PHP.
 *
 * Every function receives the NormalizedMessage and optional arguments from the
 * rule definition (e.g. eval:check_something('arg1', 2)).
 */
final class EvalRegistry
{
    /** @var array<string, callable(NormalizedMessage, array<int, string>): mixed> */
    private array $functions = [];

    /** @var array<int, array<string, mixed>> Cached HTML analyses per message uid */
    private ?MessageContext $context = null;

    private ?DnsLists $dns = null;

    private string $authServId = '';

    /** @var array<string,array<string,array<int,string>>> */
    private array $welcomeLists = [];

    /** @var array<string, bool> freemail domains (exact domain => true) */
    private array $freemailDomains = [];

    /** @var string|null regex for wildcard domains (e.g. aol.*, *.att.ne.jp) */
    private ?string $freemailWildcardRegex = null;

    /** Email pattern (without delimiters) for FreeMail/body evaluation */
    private const EMAIL_PATTERN = '[a-z0-9!#$%&\'*+\/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&\'*+\/=?^_`{|}~-]+)*@(?:[a-z0-9](?:[a-z0-9-]{0,59}[a-z0-9])?\.)+[a-z]{2,}';

    /** @var bool okLocalesAll = true (SA default ok_locales=all) */
    private bool $okLocalesAll = true;

    private ?BayesBackend $bayes = null;

    public function __construct()
    {
        $this->registerBuiltins();
        $this->registerBayesBuiltins();
    }

    public function setBayesBackend(BayesBackend $bayes): void
    {
        $this->bayes = $bayes;
    }

    public function register(string $name, callable $callback): void
    {
        $this->functions[strtolower($name)] = $callback;
    }

    public function has(string $name): bool
    {
        return isset($this->functions[strtolower($name)]);
    }

    public function setOkLocales(bool $all): void
    {
        $this->okLocalesAll = $all;
    }

    public function setFreemailDomains(array $domains): void
    {
        $this->freemailDomains = [];
        $wildcards = [];
        foreach ($domains as $key => $value) {
            // ConfigParser delivers array<string,bool> (domain => true), but callers may
            // also pass a simple list.
            $d = is_string($key) ? $key : (string) $value;
            $d = strtolower(trim($d));
            if ($d === '') {
                continue;
            }
            if (str_contains($d, '*') || str_contains($d, '?')) {
                $wildcards[] = $d;
            } else {
                $this->freemailDomains[$d] = true;
            }
        }

        $this->freemailWildcardRegex = null;
        if ($wildcards !== []) {
            $parts = [];
            foreach ($wildcards as $wc) {
                // as SA: escape '.', '*' => [^.]*, '?' => '.'
                $quoted = str_replace('.', '\\.', $wc);
                $quoted = str_replace('*', '[^.]*', $quoted);
                $quoted = str_replace('?', '.', $quoted);
                $parts[] = $quoted;
            }
            $re = '/@(?:' . implode('|', $parts) . ')$/';
            if (@preg_match($re, '') !== false) {
                $this->freemailWildcardRegex = $re;
            }
        }
    }

    /**
     * Calls an eval function with arguments already parsed.
     *
     * @param array<int, string> $args
     */
    public function call(string $name, NormalizedMessage $message, array $args = []): mixed
    {
        $key = strtolower($name);
        if (!isset($this->functions[$key])) {
            return false;
        }

        try {
            return ($this->functions[$key])($message, $args);
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * Switches the network checks on. Without this call the DNS rules never match.
     */
    public function enableDns(DnsLists $dns, ConfigParser $parser): void
    {
        $this->dns = $dns;

        // check_rbl_sub only refers to the set name; the zone for it is in check_rbl.
        $zones = [];
        foreach ($parser->getRules() as $rule) {
            if (preg_match('/^eval:check_rbl(?:_txt)?\(\s*[\'"]([^\'"]+)[\'"]\s*,\s*[\'"]([^\'"]+)[\'"]/', $rule->definition, $m) === 1) {
                $zones[$m[1]] = $m[2];
            }
        }
        $this->registerDnsBuiltins($zones, $parser->getUriLists(), $parser->getUriSkipDomains());
    }

    /** @return array{queries:int,seconds:float}|null DNS effort of the last message */
    public function dnsStats(): ?array
    {
        return $this->dns?->stats();
    }

    public function usesDns(): bool
    {
        return $this->dns !== null;
    }

    /** Identifier of one's own provider in Authentication-Results (empty = unknown). */
    public function setAuthServId(string $servId): void
    {
        $this->authServId = trim($servId);
    }

    /**
     * @param array<string,array<string,array<int,string>>> $lists
     */
    public function setWelcomeLists(array $lists): void
    {
        $this->welcomeLists = $lists;
    }

    /**
     * List checks as in Mail::SpamAssassin::Plugin::WLBLEval.
     *
     * @param array<string,array<int,string>>   $addresses
     * @param array<string,array<string,bool>>  $hosts
     */
    public function setLists(array $addresses, array $hosts): void
    {
        $inList = static function (string $address, string $list) use ($addresses): bool {
            foreach ($addresses[$list] ?? [] as $pattern) {
                $regex = '/^' . strtr(preg_quote($pattern, '/'), ['\\*' => '.*', '\\?' => '.']) . '$/';
                if (preg_match($regex, strtolower($address)) === 1) {
                    return true;
                }
            }

            return false;
        };
        $this->register('check_from_in_list', fn (NormalizedMessage $m, array $args): bool => array_filter(
            $this->context($m)->get('From:addr'),
            static fn (string $a): bool => $inList($a, (string) ($args[0] ?? ''))
        ) !== []);
        $this->register('check_replyto_in_list', fn (NormalizedMessage $m, array $args): bool => array_filter(
            $this->context($m)->get('Reply-To:addr'),
            static fn (string $a): bool => $a !== '' && $inList($a, (string) ($args[0] ?? ''))
        ) !== []);
        // The full host counts first, then the parent domains.
        $this->register('check_uri_host_listed', function (NormalizedMessage $m, array $args) use ($hosts): bool {
            $list = $hosts[(string) ($args[0] ?? '')] ?? [];
            foreach ($list === [] ? [] : $m->linkHosts() as $host) {
                $name = strtolower(rtrim((string) $host, '.'));
                while ($name !== '') {
                    if (isset($list[$name])) {
                        if ($list[$name]) {
                            return true;
                        }
                        break;
                    }
                    $dot = strpos($name, '.');
                    $name = $dot === false || filter_var($name, FILTER_VALIDATE_IP) ? '' : substr($name, $dot + 1);
                }
            }

            return false;
        });
    }

    public function setContext(MessageContext $context): void
    {
        $this->dns?->reset();
        $this->context = $context;
    }

    private function context(NormalizedMessage $m): MessageContext
    {
        return $this->context ?? MessageContext::fromMessage($m);
    }

    public function htmlAnalysisForMessage(NormalizedMessage $m): array
    {
        return $this->context($m)->html();
    }

    private function getHtmlAnalysis(NormalizedMessage $m): array
    {
        return $this->htmlAnalysisForMessage($m);
    }

    private function registerBuiltins(): void
    {
        // === Header heuristics ===

        $this->register('check_for_missing_to_header', function (NormalizedMessage $m): bool {
            if ($this->headerValueStatic($m, 'to') !== '') {
                return false;
            }
            return $this->headerValueStatic($m, 'apparently-to') === '';
        });

        $this->register('check_for_to_in_subject', function (NormalizedMessage $m, array $args): bool {
            $test = $args[0] ?? 'address';
            $full_to = $this->headerValueStatic($m, 'to');
            if ($full_to === '') {
                $full_to = $this->headerValueStatic($m, 'apparently-to');
            }
            if ($full_to === '') {
                return false;
            }
            $full_to = trim($full_to);
            $full_to = preg_replace('/^"([^"\\\\]*)"@$/', '$1@', $full_to);
            $subject = (string) ($m->subject ?? '');
            if ($test === 'address') {
                return (bool) preg_match('/\b\Q' . preg_quote($full_to, '/') . '\b/i', $subject);
            }
            // user
            $to = strtok($full_to, '@');
            if ($to === false || $to === '') {
                return false;
            }
            $subj = trim($subject);
            $pattern = '/^(?:'
                . '(?:re|fw):\s*(?:\w+\s+)?' . preg_quote($to, '/') . '$'
                . '|(?-i:' . preg_quote($to, '/') . ')\s*[,:;!?-](?:$|\s)'
                . '|' . preg_quote($to, '/') . '$'
                . '|,\s*' . preg_quote($to, '/') . '[,:;!?-]$'
                . ')/ix';
            return (bool) preg_match($pattern, $subj);
        });

        $this->register('check_header_count_range', function (NormalizedMessage $m, array $args): bool {
            $hdr = $args[0] ?? '';
            $min = (int) ($args[1] ?? 0);
            $max = isset($args[2]) ? (int) $args[2] : PHP_INT_MAX;
            $values = $this->headerValuesStatic($m, $hdr);
            $count = count($values);
            return $count >= $min && $count <= $max;
        });

        // === MIME / Content ===

        $this->register('check_for_mime', function (NormalizedMessage $m, array $args): bool {
            $needle = strtolower(trim((string) ($args[0] ?? ''), "'\" "));
            if ($needle === '') {
                return false;
            }
            $flags = $this->mimeFlags($m);
            return isset($flags[$needle]) ? (bool) $flags[$needle] : false;
        });

        $this->registerEncodingBuiltins();

        $this->register('check_for_uppercase', function (NormalizedMessage $m, array $args): bool {
            $min = (float) ($args[0] ?? 0);
            $max = (float) ($args[1] ?? 100);
            $text = implode("\n", array_slice($this->context($m)->body(), 1));
            // Very short texts say nothing about capitalisation.
            if (strlen($text) < 200) {
                return false;
            }
            $ratio = $this->uppercaseRatio($text);
            return $ratio > $min && $ratio <= $max;
        });

        $this->register('check_body_length', function (NormalizedMessage $m, array $args): bool {
            return $this->context($m)->pristineBodyLength() <= (float) ($args[0] ?? 0);
        });

        $this->register('check_blank_line_ratio', function (NormalizedMessage $m, array $args): bool {
            $min = (float) ($args[0] ?? 0);
            $max = (float) ($args[1] ?? 100);
            $minlines = isset($args[2]) ? (int) $args[2] : 1;
            if ($minlines < 1) {
                $minlines = 1;
            }
            $fulltext = $this->decodedBodyTextArray($m);
            $nlines = 0;
            $blank = 0;
            foreach ($fulltext as $chunk) {
                $lines = explode("\n", $chunk);
                foreach ($lines as $line) {
                    $nlines++;
                    if (trim($line) === '') {
                        $blank++;
                    }
                }
            }
            if ($nlines < $minlines) {
                return false;
            }
            $ratio = 100.0 * $blank / $nlines;
            if ($min == 0) {
                return $ratio <= $max;
            }
            return $ratio > $min && $ratio <= $max;
        });

        $this->register('tvd_vertical_words', function (NormalizedMessage $m, array $args): bool {
            $min = (float) ($args[0] ?? 0);
            $max = (float) ($args[1] ?? 101);
            if ($max >= 100) {
                $max = 101;
            }
            $text = $this->decodedBodyTextArray($m);
            $maxPct = -1;
            foreach ($text as $chunk) {
                foreach (explode("\n", $chunk) as $line) {
                    $len = strlen($line);
                    if ($len > 5) {
                        $spaces = substr_count($line, ' ');
                        $nonspaces = $len - $spaces;
                        if ($spaces > $nonspaces || $nonspaces == 0) {
                            $pct = 100;
                        } else {
                            $pct = (int) (100 * $spaces / $nonspaces);
                        }
                        if ($pct > $maxPct) {
                            $maxPct = $pct;
                        }
                    }
                }
            }
            if ($maxPct < 0) {
                $maxPct = -1;
            }
            return $maxPct >= $min && $maxPct < $max;
        });

        // === HTML evals using HtmlMetrics ===

        $this->register('html_range', function (NormalizedMessage $m, array $args): bool {
            $test = $args[0] ?? '';
            $min = isset($args[1]) ? (float) $args[1] : null;
            $max = isset($args[2]) ? (float) $args[2] : null;
            foreach ($this->getHtmlAnalysis($m) as $html) {
                if (!isset($html[$test])) {
                    continue;
                }
                $value = $html[$test];
                if ($max === null) {
                    return $value > $min;
                }
                if (is_string($value) && $value === 'inf') {
                    return false;
                }
                return (float) $value > $min && (float) $value <= $max;
            }
            return false;
        });

        $this->register('html_tag_exists', function (NormalizedMessage $m, array $args): bool {
            $tag = trim((string) ($args[0] ?? ''));
            if ($tag === '') {
                return false;
            }
            foreach ($this->getHtmlAnalysis($m) as $html) {
                if (isset($html['inside'][$tag])) {
                    return true;
                }
            }
            return false;
        });

        $this->register('html_test', function (NormalizedMessage $m, array $args): bool {
            $test = trim((string) ($args[0] ?? ''));
            if ($test === '') {
                return false;
            }
            foreach ($this->getHtmlAnalysis($m) as $html) {
                if (!empty($html[$test])) {
                    return true;
                }
            }
            return false;
        });

        $this->register('html_tag_balance', function (NormalizedMessage $m, array $args): bool {
            $tag = trim((string) ($args[0] ?? ''));
            $expr = trim((string) ($args[1] ?? ''));
            if ($tag === '' || $expr === '') {
                return false;
            }
            foreach ($this->getHtmlAnalysis($m) as $html) {
                if (isset($html['inside'][$tag])) {
                    $val = (int) ($html['inside'][$tag] ?? 0);
                    return self::compare((float) $val, $expr);
                }
            }
            return false;
        });

        $this->register('html_image_only', function (NormalizedMessage $m, array $args): bool {
            $min = (float) ($args[0] ?? 0);
            $max = (float) ($args[1] ?? 0);
            foreach ($this->getHtmlAnalysis($m) as $html) {
                if (isset($html['inside']['img'], $html['length'])
                    && $html['length'] > $min && $html['length'] <= $max) {
                    return true;
                }
            }
            return false;
        });

        $this->register('html_image_ratio', function (NormalizedMessage $m, array $args): bool {
            $min = isset($args[0]) ? (float) $args[0] : 0;
            $max = isset($args[1]) ? (float) $args[1] : null;
            foreach ($this->getHtmlAnalysis($m) as $html) {
                if (isset($html['non_space_len']) && (float) ($html['image_area'] ?? 0) > 0) {
                    $ratio = $html['non_space_len'] / $html['image_area'];
                    if ($ratio > $min && ($max === null || $ratio <= $max)) {
                        return true;
                    }
                }
            }
            return false;
        });

        $this->register('html_charset_faraway', function (NormalizedMessage $m): bool {
            if ($this->okLocalesAll) {
                return false;
            }
            foreach ($this->getHtmlAnalysis($m) as $html) {
                if (isset($html['charsets'])) {
                    $charsetList = explode(' ', (string) $html['charsets']);
                    $bad = 0;
                    $okay = 0;
                    foreach ($charsetList as $c) {
                        if ($c !== '') {
                            if ($this->isCharsetOkForLocales($c)) {
                                $okay++;
                            } else {
                                $bad++;
                            }
                        }
                    }
                    if ($bad > 0 && $bad >= $okay) {
                        return true;
                    }
                }
            }
            return false;
        });

        $this->register('html_eval', function (NormalizedMessage $m, array $args): bool {
            $test = $args[0] ?? '';
            $expr = $args[1] ?? '';
            if ($test === '' || $expr === '') {
                return false;
            }
            foreach ($this->getHtmlAnalysis($m) as $html) {
                if (isset($html[$test]) && $html[$test] !== null) {
                    $val = $html[$test];
                    return self::compare((float) $val, (string) $expr);
                }
            }
            return false;
        });

        $this->register('html_text_match', function (NormalizedMessage $m, array $args): bool {
            $section = $args[0] ?? '';
            $regex = $args[1] ?? '';
            if ($section === '' || $regex === '') {
                return false;
            }
            $re = $this->compileRawRegex($regex);
            if ($re === null) {
                return false;
            }
            foreach ($this->getHtmlAnalysis($m) as $html) {
                if (isset($html[$section]) && is_array($html[$section])) {
                    foreach ($html[$section] as $s) {
                        if ($s !== null && is_string($s) && preg_match($re, $s) === 1) {
                            return true;
                        }
                    }
                }
            }
            return false;
        });

        $this->register('check_iframe_src', function (NormalizedMessage $m): bool {
            foreach ($this->getHtmlAnalysis($m) as $html) {
                if (isset($html['uri_detail']) && is_array($html['uri_detail'])) {
                    foreach ($html['uri_detail'] as $v) {
                        if (is_array($v['types'] ?? null) && isset($v['types']['iframe'])) {
                            return true;
                        }
                    }
                }
            }
            return false;
        });

        $this->register('check_uri_truncated', function (NormalizedMessage $m): bool {
            foreach ($this->getHtmlAnalysis($m) as $html) {
                if (isset($html['uri_truncated']) && $html['uri_truncated']) {
                    return true;
                }
            }
            return false;
        });

        // === Other header / body evals ===

        $this->register('check_unresolved_template', function (NormalizedMessage $m): bool {
            $all = $this->headerValueStatic($m, 'all');
            foreach (explode("\n", $all) as $header) {
                if (preg_match('/%[A-Z][A-Z_-]/', $header)
                    && !preg_match('/^(?:X-VMS-To|X-UIDL|X-Face|To|Cc|From|Subject|References|In-Reply-To|(?:X-|Resent-|X-Original-)?Message-Id):/i', $header)) {
                    return true;
                }
            }
            return false;
        });

        $this->register('check_ratware_name_id', function (NormalizedMessage $m): bool {
            $mid = $this->headerValueStatic($m, 'MESSAGEID');
            $from = $this->headerValueStatic($m, 'From');
            if (preg_match('/<[A-Z]{28}\.([^>]+?)>/', $mid, $mm)
                && preg_match('/"[^"]+"\s*<\Q' . $mm[1] . '\E>/', $from)) {
                return true;
            }
            return false;
        });

        $this->register('check_ratware_envelope_from', function (NormalizedMessage $m): bool {
            $to = $this->headerValueStatic($m, 'To:addr');
            $from = $this->headerValueStatic($m, 'EnvelopeFrom:addr');
            if ($from === '' || $to === '') {
                return false;
            }
            if (preg_match('/^SRS\d[=+-]/i', $from)) {
                return false;
            }
            if (preg_match('/^([^@]+)@(.+)$/', $to, $mm)) {
                $dom = $mm[2];
                $user = $mm[1];
                if (preg_match('/\b' . preg_quote($dom, '/') . '\.' . preg_quote($user, '/') . '@/i', $from)) {
                    return true;
                }
            }
            return false;
        });

        $this->register('check_outlook_message_id', function (NormalizedMessage $m): bool {
            $id = $this->headerValueStatic($m, 'MESSAGEID');
            if (!preg_match('/^<[0-9a-f]{4}([0-9a-f]{8})\$[0-9a-f]{8}\$[0-9a-f]{8}\@/', $id, $mm)) {
                return false;
            }
            $timetoken = hexdec($mm[1]);
            $x = 0.0023283064365387;
            $y = 27111902.8329849;
            $fudge = 250;
            $dateStr = $this->headerValueStatic($m, 'Date');
            $expected = (int) (strtotime($dateStr) * $x + $y);
            if (abs($timetoken - $expected) < $fudge) {
                return false;
            }
            $received = $this->headerValueStatic($m, 'Received');
            $expected = (int) (strtotime($received) * $x + $y);
            return abs($timetoken - $expected) >= $fudge;
        });

        $this->register('subject_is_all_caps', function (NormalizedMessage $m): bool {
            $subject = trim((string) ($m->subject ?? ''));
            $subject = preg_replace('/^(?:(?:Re|Fwd|Fw|Aw|Antwort|WG|SV|VB|VS|VL):\s*)+/i', '', $subject);
            if (!preg_match('/\s/', $subject)) {
                return false;
            }
            $letters = preg_replace('/[^a-zA-Z]/', '', $subject);
            if (strlen($letters) < 10) {
                return false;
            }
            $subjRaw = $this->headerValueStatic($m, 'Subject:raw');
            if (preg_match('/=\?[^?]+\?i\?/', $subjRaw)) {
                return false;
            }
            return $letters === strtoupper($letters) && strlen($letters) > 0;
        });

        $this->register('sorted_recipients', function (NormalizedMessage $m): bool {
            $inputs = [];
            foreach (['to', 'cc'] as $h) {
                $vals = $this->headerValuesStatic($m, $h);
                foreach ($vals as $v) {
                    $inputs[] = trim($v);
                }
            }
            $inputs = array_unique($inputs);
            return count($inputs) >= 7
                && implode(',', $inputs) === implode(',', array_values(array_unique($inputs)));
        });

        $this->register('similar_recipients', function (NormalizedMessage $m, array $args): bool {
            $min = isset($args[0]) ? (float) $args[0] : -1.0;
            $max = isset($args[1]) ? (float) $args[1] : -1.0;
            $inputs = [];
            foreach (['to', 'cc'] as $h) {
                $vals = $this->headerValuesStatic($m, $h);
                foreach ($vals as $v) {
                    $inputs[] = trim($v);
                }
            }
            $inputs = array_unique($inputs);
            $count = count($inputs);
            if ($count < 5) {
                return false;
            }
            $users = [];
            $hosts = [];
            foreach ($inputs as $v) {
                $at = strpos($v, '@');
                if ($at === false) {
                    $users[] = $v;
                    $hosts[] = '';
                } else {
                    $users[] = substr($v, 0, $at);
                    $hosts[] = substr($v, $at + 1);
                }
            }
            $hits = 0;
            $combinations = 0;
            for ($i = 0; $i < $count; $i++) {
                for ($j = $i + 1; $j < $count; $j++) {
                    if ($users[$i] === $users[$j]) {
                        $hits++;
                    }
                    if ($hosts[$i] === $hosts[$j]) {
                        $hits++;
                    }
                    $combinations++;
                }
            }
            $pct = $combinations > 0 ? $hits / $combinations : 0;
            if ($min >= 0 && !($pct >= $min)) {
                return false;
            }
            if ($max >= 0 && !($pct < $max)) {
                return false;
            }
            return true;
        });

        // === FreeMail (port of Mail::SpamAssassin::Plugin::FreeMail) ===

        $this->register('check_freemail_header', function (NormalizedMessage $m, array $args): bool {
            $header = trim((string) ($args[0] ?? ''));
            if ($header === '') {
                return false;
            }
            $regex = isset($args[1]) && $args[1] !== '' ? $this->compileRawRegex((string) $args[1]) : null;
            if (isset($args[1]) && $args[1] !== '' && $regex === null) {
                return false;
            }

            $emails = strcasecmp($header, 'EnvelopeFrom') === 0
                ? $this->envelopeFromAddresses($m)
                : $this->parseHeaderEmails($m, $header);
            if ($emails === []) {
                return false;
            }

            foreach ($emails as $email) {
                if (!$this->isFreemail($email)) {
                    continue;
                }
                if ($regex !== null && @preg_match($regex, $email) !== 1) {
                    continue;
                }
                return true;
            }
            return false;
        });

        $this->register('check_freemail_from', function (NormalizedMessage $m, array $args): bool {
            $regex = isset($args[0]) && $args[0] !== '' ? $this->compileRawRegex((string) $args[0]) : null;
            if (isset($args[0]) && $args[0] !== '' && $regex === null) {
                return false;
            }

            $fromAddrs = [];
            foreach ($this->allFromAddresses($m) as $email) {
                $email = preg_replace('/\.{2,}/', '.', $email) ?? $email;
                if ($email !== '') {
                    $fromAddrs[$email] = true;
                }
            }
            if ($fromAddrs === []) {
                return false;
            }

            foreach (array_keys($fromAddrs) as $email) {
                if (!$this->isFreemail($email)) {
                    continue;
                }
                if ($regex !== null && @preg_match($regex, $email) !== 1) {
                    continue;
                }
                return true;
            }
            return false;
        });

        $this->register('check_freemail_replyto', function (NormalizedMessage $m, array $args): bool {
            $what = isset($args[0]) && $args[0] !== '' ? (string) $args[0] : 'replyto';
            if ($what !== 'replyto' && $what !== 'reply') {
                return false;
            }

            // Skip bulk/bounce senders (freemail_skip_bulk_envfrom = 1)
            $envFrom = $this->envelopeFromAddresses($m)[0] ?? '';
            if ($envFrom !== '' && @preg_match(
                '/^(?:(?:post|host|domain)master|double-bounce|(?:sentto|owner|return|(?:gr)?bounced?)-.+|-(?:request|bounces?|admin|owner)|\b(?:do[._-]?)?no[._-]?repl(?:y|ies)|.+=.+)@/i',
                $envFrom
            ) === 1) {
                return false;
            }

            $fromAddrs = $this->parseHeaderEmails($m, 'From');
            $replytoAddrs = $this->parseHeaderEmails($m, 'Reply-To');

            $fromIsFm = false;
            foreach ($fromAddrs as $email) {
                if ($this->isFreemail($email)) {
                    $fromIsFm = true;
                    break;
                }
            }
            $replytoIsFm = false;
            foreach ($replytoAddrs as $email) {
                if ($this->isFreemail($email)) {
                    $replytoIsFm = true;
                    break;
                }
            }

            $inReplyto = [];
            foreach ($replytoAddrs as $email) {
                $inReplyto[$email] = true;
            }
            $fromNotInReplyto = true;
            foreach ($fromAddrs as $email) {
                if (isset($inReplyto[$email])) {
                    $fromNotInReplyto = false;
                }
            }

            if ($fromIsFm && $replytoIsFm && $fromNotInReplyto) {
                return true;
            }

            if ($what === 'replyto') {
                if (!$replytoIsFm) {
                    return false;
                }
            } else {
                if ($replytoAddrs !== [] && !$replytoIsFm) {
                    return false;
                }
                if ($replytoAddrs === [] && !$fromIsFm) {
                    return false;
                }
            }

            $bodyFm = $this->freemailBodyEmails($m);
            if ($bodyFm === null) {
                return false;
            }
            if ($bodyFm !== []) {
                $replyAddrs = $what === 'replyto' ? $replytoAddrs : ($replytoIsFm ? $replytoAddrs : $fromAddrs);
                foreach ($bodyFm as $bodyEmail) {
                    foreach ($replyAddrs as $replyEmail) {
                        if ($bodyEmail !== $replyEmail) {
                            return true;
                        }
                    }
                }
            }
            return false;
        });

        // === HeaderEval: shifted date and illegal characters ===

        $this->register('check_for_shifted_date', function (NormalizedMessage $m, array $args): bool {
            $min = (string) ($args[0] ?? 'undef');
            $max = (string) ($args[1] ?? 'undef');
            $diff = $this->dateDiffForMessage($m);
            return ($min === 'undef' || $diff >= 3600 * (float) $min)
                && ($max === 'undef' || $diff < 3600 * (float) $max);
        });

        $this->registerEncodingBuiltins();
        $this->registerAuthBuiltins();
        $this->registerMimeBuiltins();
    }

    /**
     * SPF and DKIM. Instead of querying ourselves, the result recorded by the
     * provider's mail server is taken over. Only the topmost Authentication-Results
     * header counts, the sender can send further ones along.
     */
    private function registerAuthBuiltins(): void
    {
        $auth = fn(NormalizedMessage $m): string => $this->context($m)->authResults($this->authServId);
        $spf = function (NormalizedMessage $m) use ($auth): string {
            if (preg_match('/\bspf=(\w+)/', $auth($m), $r) === 1) {
                return $r[1];
            }
            $header = strtolower($this->context($m)->rawValues('received-spf')[0] ?? '');

            return preg_match('/^\s*(\w+)/', $header, $r) === 1 ? $r[1] : '';
        };
        foreach (['pass', 'fail', 'softfail', 'neutral', 'none', 'permerror', 'temperror'] as $result) {
            $this->register('check_for_spf_' . $result, static fn(NormalizedMessage $m): bool => $spf($m) === $result);
        }

        $this->register('check_dkim_signed', fn(NormalizedMessage $m): bool => $this->context($m)->rawValues('dkim-signature') !== []);
        $this->register('check_dkim_valid', static fn(NormalizedMessage $m): bool => preg_match('/\bdkim=pass\b/', $auth($m)) === 1);
        $aligned = function (NormalizedMessage $m) use ($auth): bool {
            if ($m->fromDomain === '') {
                return false;
            }
            preg_match_all('/\bdkim=pass\b[^;]*?header\.(?:d=|i=@?)([\w.-]+)/', $auth($m), $r);
            foreach ($r[1] as $domain) {
                if (MessageContext::orgDomain($domain) === MessageContext::orgDomain($m->fromDomain)) {
                    return true;
                }
            }
            return false;
        };
        $this->register('check_dkim_valid_author_sig', $aligned);
        $this->register('check_dkim_valid_envelopefrom', static fn(NormalizedMessage $m): bool => preg_match('/\bdkim=pass\b/', $auth($m)) === 1
            && $aligned($m));

        $this->registerWelcomeListBuiltins();
        $this->registerHeaderCheckBuiltins($auth);

        // === RelayEval ===
        $this->register('check_no_relays', fn(NormalizedMessage $m): bool => $this->context($m)->relays()['all'] === []);
        $this->register('check_all_trusted', fn(NormalizedMessage $m): bool => $this->context($m)->relays()['all'] !== []
            && $this->context($m)->relays()['external'] === []);
    }

    /** @param \Closure(NormalizedMessage):string $auth */
    private function registerHeaderCheckBuiltins(\Closure $auth): void
    {
        $checks = [
            'check_for_forged_hotmail_received_headers'   => HeaderChecks::forgedHotmail(...),
            'check_for_no_hotmail_received_headers'       => HeaderChecks::noHotmail(...),
            'check_for_forged_eudoramail_received_headers' => HeaderChecks::forgedEudoramail(...),
            'check_for_forged_yahoo_received_headers'     => HeaderChecks::forgedYahoo(...),
            'check_for_forged_gmail_received_headers'     => HeaderChecks::forgedGmail(...),
            'check_for_forged_juno_received_headers'      => HeaderChecks::forgedJuno(...),
            'check_for_fake_aol_relay_in_rcvd'            => HeaderChecks::fakeAolRelay(...),
            'check_for_numeric_helo'                      => HeaderChecks::numericHelo(...),
            'helo_ip_mismatch'                            => HeaderChecks::heloIpMismatch(...),
            'check_for_forged_received_trail'             => static fn(MessageContext $c): bool => HeaderChecks::forgedReceived($c)['from'] > 1,
            'check_for_forged_received_ip_helo'           => static fn(MessageContext $c): bool => HeaderChecks::forgedReceived($c)['ip'] > 0,
            'check_for_no_rdns_dotcom_helo'               => HeaderChecks::noRdnsDotcomHelo(...),
            'check_for_sender_no_reverse'                 => HeaderChecks::senderNoReverse(...),
            'check_equal_from_domains'                    => HeaderChecks::differentFromDomains(...),
            'check_https_ip_mismatch'                     => HeaderChecks::httpsIpMismatch(...),
        ];
        foreach ($checks as $name => $check) {
            $this->register($name, fn(NormalizedMessage $m): bool => $check($this->context($m)));
        }

        $this->register('check_for_from_domain_in_received_headers', fn(NormalizedMessage $m, array $args): bool =>
            HeaderChecks::fromDomainInReceived($this->context($m), (string) ($args[0] ?? ''), (string) ($args[1] ?? 'true')));
        $this->register('check_illegal_chars', fn(NormalizedMessage $m, array $args): bool =>
            HeaderChecks::illegalChars($this->context($m), (string) ($args[0] ?? ''), (float) ($args[1] ?? 0), (int) ($args[2] ?? 0)));
        $this->register('check_msg_parse_flags', fn(NormalizedMessage $m, array $args): bool =>
            $this->context($m)->parseFlag((string) ($args[0] ?? '')));

        // BodyEval: $args[0] is the lower, $args[1] the upper bound in percent
        $this->register('multipart_alternative_difference', function (NormalizedMessage $m, array $args): bool {
            $min = (float) ($args[0] ?? 0);
            $max = (string) ($args[1] ?? 'undef');
            $diff = HeaderChecks::alternativeDifference($this->context($m))['diff'];

            return ($min === 0.0 || $diff > $min) && ($max === 'undef' || $diff <= (float) $max);
        });
        $this->register('multipart_alternative_difference_count', function (NormalizedMessage $m, array $args): bool {
            $r = HeaderChecks::alternativeDifference($this->context($m));

            return $r['html'] > (int) ($args[1] ?? 0) && $r['text'] / $r['html'] > (float) ($args[0] ?? 0);
        });

        foreach (['pass', 'fail', 'softfail', 'neutral', 'none', 'permerror', 'temperror'] as $result) {
            $this->register('check_for_spf_helo_' . $result, static fn(NormalizedMessage $m): bool =>
                preg_match('/\bspf=' . $result . '\b[^;]*\bsmtp\.helo=/', $auth($m)) === 1);
        }
    }

    /** Further checks on the MIME structure (Plugin::MIMEEval). */
    private function registerMimeBuiltins(): void
    {
        $htmlType = fn(NormalizedMessage $m): bool => stripos($this->context($m)->first('content-type'), 'text/html') === 0;

        $this->register('check_for_mime_html', fn(NormalizedMessage $m): bool => $htmlType($m)
            || $this->mimeFlags($m)['mime_body_html_count'] > 0);
        $this->register('check_for_mime_html_only', fn(NormalizedMessage $m): bool => $htmlType($m)
            || ($this->mimeFlags($m)['mime_body_html_count'] > 0 && $this->mimeFlags($m)['mime_body_text_count'] == 0));
        $this->register('check_mime_multipart_ratio', function (NormalizedMessage $m, array $args): bool {
            $ratio = $this->mimeFlags($m)['mime_multipart_ratio'];

            return $ratio >= (float) ($args[0] ?? 0) && $ratio < (float) ($args[1] ?? 0);
        });
        $this->register('check_for_ascii_text_illegal', fn(NormalizedMessage $m): bool => $this->mimeFlags($m)['mime_ascii_text_illegal'] > 0);
    }

    /**
     * @param array<string,string> $zones set name => zone
     * @param array<string,array{zone:string,type:string,subtest:string,flags:array<string,bool>}> $uriLists
     * @param array<string,bool> $skip
     */
    private function registerDnsBuiltins(array $zones, array $uriLists, array $skip): void
    {
        $rbl = function (NormalizedMessage $m, string $set, string $zone, string $subtest, string $type): bool {
            foreach ($this->relayIps($m, $set) as $ip) {
                $name = implode('.', array_reverse(explode('.', $ip))) . '.' . $zone;
                foreach ($this->dns->query($name, $type) as $answer) {
                    if (DnsLists::matches($answer, $subtest, $type)) {
                        return true;
                    }
                }
            }
            return false;
        };
        $this->register('check_rbl', static fn(NormalizedMessage $m, array $a): bool => $rbl($m, (string) ($a[0] ?? ''), (string) ($a[1] ?? ''), (string) ($a[2] ?? ''), 'A'));
        $this->register('check_rbl_txt', static fn(NormalizedMessage $m, array $a): bool => $rbl($m, (string) ($a[0] ?? ''), (string) ($a[1] ?? ''), (string) ($a[2] ?? ''), 'TXT'));
        $this->register('check_rbl_sub', static fn(NormalizedMessage $m, array $a): bool => isset($zones[$a[0] ?? ''])
            && $rbl($m, (string) $a[0], $zones[$a[0]], (string) ($a[1] ?? ''), 'A'));

        $this->register('check_uridnsbl', function (NormalizedMessage $m, array $args) use ($uriLists, $skip): bool {
            $list = $uriLists[$args[0] ?? ''] ?? null;
            if ($list === null) {
                return false;
            }
            foreach ($this->uriHosts($m, $skip) as $host) {
                if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
                    if (isset($list['flags']['domains_only'])) {
                        continue;
                    }
                    $host = implode('.', array_reverse(explode('.', $host)));
                } elseif (isset($list['flags']['ips_only'])) {
                    continue;
                }
                foreach ($this->dns->query($host . '.' . $list['zone'], $list['type']) as $answer) {
                    if (DnsLists::matches($answer, $list['subtest'], $list['type'])) {
                        return true;
                    }
                }
            }
            return false;
        });

        // Sender domain without MX and A: nobody can reply to it.
        $this->register('check_dns_sender', function (NormalizedMessage $m): bool {
            if (!str_contains($m->fromDomain, '.')) {
                return false;
            }
            $domain = MessageContext::orgDomain($m->fromDomain);
            foreach ([$m->fromDomain, $domain] as $name) {
                if ($this->dns->query($name, 'MX') !== [] || $this->dns->query($name, 'A') !== []) {
                    return false;
                }
            }
            // Only evaluate if DNS is answering at all right now.
            return $this->dns->query('spamassassin.apache.org', 'A') !== [];
        });
    }

    /** @return array<int,string> sender IPs a list shall check */
    private function relayIps(NormalizedMessage $m, string $set): array
    {
        // "-lastexternal"/"-firsttrusted" mean the handover to one's own provider.
        $limit = preg_match('/-(?:lastexternal|firsttrusted)$/', $set) === 1 ? 1 : 2;
        $ips = [];
        foreach ($this->context($m)->relays()['external'] as $relay) {
            if (filter_var($relay['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false) {
                $ips[$relay['ip']] = true;
            }
            if ($limit === 1 || count($ips) >= $limit) {
                break;
            }
        }

        return array_keys($ips);
    }

    /**
     * @param array<string,bool> $skip
     * @return array<int,string> organisational domains or IPs from the links
     */
    private function uriHosts(NormalizedMessage $m, array $skip): array
    {
        $hosts = [];
        foreach ($this->context($m)->uris() as $uri) {
            if (preg_match('~^(?:(?:https?|ftp):/*(?:[^/?#@]*@)?|mailto:[^@?]*@)([a-z0-9.-]+)~i', $uri, $match) !== 1) {
                continue;
            }
            $host = strtolower(trim($match[1], '.'));
            $isIp = filter_var($host, FILTER_VALIDATE_IP) !== false;
            $domain = $isIp ? $host : MessageContext::orgDomain($host);
            if (str_contains($domain, '.') && !isset($skip[$host]) && !isset($skip[$domain])) {
                $hosts[$domain] = true;
            }
            if (count($hosts) >= 6) {
                break;
            }
        }

        return array_map('strval', array_keys($hosts));
    }

    /**
     * Welcome lists: known senders are exonerated, but only if DKIM or SPF confirm
     * their authenticity in a trustworthy header.
     */
    private function registerWelcomeListBuiltins(): void
    {
        foreach (['def_' => 'def_', '' => ''] as $prefix) {
            $this->register("check_for_{$prefix}dkim_welcomelist_from", fn(NormalizedMessage $m): bool => $this->welcomedByDkim($m, $prefix));
            $this->register("check_for_{$prefix}spf_welcomelist_from", fn(NormalizedMessage $m): bool => $this->welcomedBySpf($m, $prefix));
        }
        $this->register('check_for_matching_env_and_hdr_from', function (NormalizedMessage $m): bool {
            $context = $this->context($m);
            $from = strtolower((string) ($context->get('From:addr')[0] ?? ''));

            return $from !== '' && $context->envelopeFrom() === $from;
        });
    }

    private function welcomedByDkim(NormalizedMessage $m, string $prefix): bool
    {
        $context = $this->context($m);
        if (!$context->authResultsProven($this->authServId)) {
            return false;
        }
        preg_match_all('/\bdkim=pass\b[^;]*?\bheader\.(?:d=|i=[^@;\s]*@)([\w.-]+)/', $context->authResults($this->authServId), $signed);
        if ($signed[1] === []) {
            return false;
        }

        foreach ($context->get('From:addr') as $from) {
            $from = strtolower($from);
            $authorDomain = substr((string) strrchr($from, '@'), 1);
            // From "welcomelist_auth" only the signature of the sender domain itself counts.
            foreach ($this->welcomeDomains($prefix . 'auth', $from) as $ignored) {
                if (in_array($authorDomain, $signed[1], true)) {
                    return true;
                }
            }
            foreach ($this->welcomeDomains($prefix . 'dkim', $from) as $required) {
                foreach ($signed[1] as $domain) {
                    $match = $required === '' ? $domain === $authorDomain
                        : (str_starts_with($required, '*.') ? str_ends_with($domain, substr($required, 1)) : $domain === $required);
                    if ($match) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private function welcomedBySpf(NormalizedMessage $m, string $prefix): bool
    {
        $context = $this->context($m);
        $envelope = $context->envelopeFrom();
        if ($envelope === '' || !$context->authResultsProven($this->authServId)
            || preg_match('/\bspf=pass\b/', $context->authResults($this->authServId)) !== 1) {
            return false;
        }
        // Stricter than the original: envelope and sender domain have to belong together,
        // so that a foreign From: is not exonerated as well.
        $envelopeDomain = MessageContext::orgDomain(substr((string) strrchr($envelope, '@'), 1));
        if ($envelopeDomain !== MessageContext::orgDomain($m->fromDomain)) {
            return false;
        }

        return $this->welcomeDomains($prefix . 'auth', $envelope) !== []
            || $this->welcomeDomains($prefix . 'spf', $envelope) !== [];
    }

    /** @return array<int,string> signing domains of all matching entries */
    private function welcomeDomains(string $list, string $address): array
    {
        $domains = [];
        foreach ($this->welcomeLists[$list] ?? [] as $pattern => $required) {
            $pattern = (string) $pattern;
            if (str_contains($pattern, '*') || str_contains($pattern, '?')) {
                $regex = '/^' . strtr(preg_quote($pattern, '/'), ['\\*' => '.*', '\\?' => '.']) . '$/';
                if (preg_match($regex, $address) !== 1) {
                    continue;
                }
            } elseif ($pattern !== $address) {
                continue;
            }
            array_push($domains, ...$required);
        }

        return $domains;
    }

    private function registerEncodingBuiltins(): void
    {
        // === Encoding and detail evaluators (port of Mail::SpamAssassin::Plugin::MIMEEval) ===

        $this->register('check_qp_ratio', function (NormalizedMessage $m, array $args): bool {
            return $this->mimeFlags($m)['mime_qp_ratio'] >= (float) ($args[0] ?? 0.0);
        });

        $this->register('check_base64_length', function (NormalizedMessage $m, array $args): bool {
            $min = (int) ($args[0] ?? 0);
            $max = isset($args[1]) && $args[1] !== 'inf' ? (int) $args[1] : PHP_INT_MAX;
            $cte = strtolower($this->headerValueStatic($m, 'content-transfer-encoding'));
            $body = $m->rawBody !== '' ? $m->rawBody : $m->text;
            if (!str_contains($cte, 'base64') || $body === '') {
                return false;
            }
            $lines = preg_split("/\r\n|\n|\r/", $body) ?: [];
            $maxLineLen = 0;
            foreach ($lines as $line) {
                $l = strlen($line);
                if ($l > $maxLineLen) {
                    $maxLineLen = $l;
                }
            }
            return $maxLineLen >= $min && $maxLineLen <= $max;
        });

        $this->register('check_abundant_unicode_ratio', function (NormalizedMessage $m, array $args): bool {
            $min = (float) ($args[0] ?? 0.0);
            return $min > 0 && $this->mimeFlags($m)['mime_text_unicode_ratio'] >= $min;
        });
    }

    private function registerBayesBuiltins(): void
    {
        $this->register('check_bayes', function (NormalizedMessage $m, array $args): bool {
            if ($this->bayes === null) {
                return false;
            }
            $min = (float) ($args[0] ?? 0.0);
            $max = isset($args[1]) ? (float) $args[1] : 1.0;

            $text = trim($m->subject . "\n" . $m->text);

            // Call the Bayes backend
            $result = $this->bayes->classify($text);

            if (!($result['trained'] ?? false)) {
                return false;
            }
            $prob = (float) $result['probability'];
            return $prob > $min && $prob <= $max;
        });

        // Bayes learning (for the JobRunner or manual triggers)
        $this->register('bayes_learn', function (NormalizedMessage $m, array $args): bool {
            if ($this->bayes === null) {
                return false;
            }
            $isSpam = (bool) ($args[0] ?? false);
            $text = trim($m->subject . "\n" . $m->text);
            return $this->bayes->learn($text, $isSpam);
        });
    }

    private function isCharsetOkForLocales(string $charset): bool
    {
        // TODO: implementation
        return true;
    }

    // ---------- Helper methods ----------

    /**
     * Extracts all email addresses from a header (like SA :addr), lower-cased and
     * without invalid spaces.
     *
     * @return array<int, string>
     */
    private function parseHeaderEmails(NormalizedMessage $m, string $header): array
    {
        $values = $this->headerValuesStatic($m, $header);
        if ($values === []) {
            return [];
        }

        $emails = [];
        foreach ($values as $value) {
            // A header can also be a list of addresses: "a@x, b@y"
            $value = (string) $value;
            if (preg_match_all('/' . self::EMAIL_PATTERN . '/i', $value, $matches) > 0) {
                foreach ($matches[0] as $email) {
                    $emails[] = strtolower(trim($email));
                }
            }
        }

        return array_values(array_unique($emails));
    }

    /**
     * Envelope-From addresses (SA: EnvelopeFrom). Since IMAP does not deliver the
     * SMTP envelope, it is read from Return-Path or the envelope headers, as SA does.
     *
     * @return array<int, string>
     */
    private function envelopeFromAddresses(NormalizedMessage $m): array
    {
        $candidates = ['x-envelope-from', 'envelope-sender', 'return-path'];
        foreach ($candidates as $name) {
            $emails = $this->parseHeaderEmails($m, $name);
            if ($emails !== []) {
                return $emails;
            }
        }

        // Fallback: envelope-from in the first Received header (e.g. "(envelope-from <x@y>)")
        $received = $this->headerValuesStatic($m, 'received');
        if ($received !== []) {
            $first = (string) $received[0];
            if (preg_match('/\((?:(?:return-path|envelope-(?:sender|from))[:= ]+)\s*<?(' . self::EMAIL_PATTERN . ')>?/i', $first, $mm) === 1) {
                return [strtolower($mm[1])];
            }
        }

        return [];
    }

    /**
     * All From addresses (SA: all_from_addrs).
     *
     * @return array<int, string>
     */
    private function allFromAddresses(NormalizedMessage $m): array
    {
        $headers = ['from', 'envelope-sender', 'resent-from', 'resent-sender', 'x-envelope-from'];
        $out = [];
        foreach ($headers as $header) {
            foreach ($this->parseHeaderEmails($m, $header) as $email) {
                $out[] = $email;
            }
        }
        foreach ($this->envelopeFromAddresses($m) as $email) {
            $out[] = $email;
        }
        return array_values(array_unique($out));
    }

    /**
     * Checks whether an address belongs to a freemail provider.
     */
    private function isFreemail(string $email): bool
    {
        $email = strtolower(trim($email));
        if ($email === '' || !str_contains($email, '@')) {
            return false;
        }
        if ($this->freemailDomains === [] && $this->freemailWildcardRegex === null) {
            return false;
        }
        $domain = substr($email, strrpos($email, '@') + 1);
        if ($domain === '') {
            return false;
        }
        if (isset($this->freemailDomains[$domain])) {
            return true;
        }
        if ($this->freemailWildcardRegex !== null && @preg_match($this->freemailWildcardRegex, $email) === 1) {
            return true;
        }
        return false;
    }

    /**
     * Freemail addresses in the body (like FreeMail::_parse_body).
     * Returns null if the SA limits were exceeded (the check is then to be aborted).
     *
     * @return array<int, string>|null
     */
    private function freemailBodyEmails(NormalizedMessage $m): ?array
    {
        $texts = $this->decodedBodyTextArray($m);
        if ($texts === []) {
            return [];
        }

        $seen = [];
        $emails = [];
        $allCount = 0;

        foreach ($texts as $text) {
            // Remove URLs with emails contained in them
            $line = preg_replace('/<?https?:\/\/\S{0,255}(?:@|%40)\S{0,255}/i', ' ', $text) ?? $text;
            // Remove emails in angle brackets (except mailto:)
            $line = preg_replace('/<?(?<!mailto:)' . self::EMAIL_PATTERN . '(?:>|\s{1,10}(?!(?:fa(?:x|csi)|tel|phone|e?-?mail))[a-z]{2,11}:)/i', ' ', $line) ?? $line;

            if (preg_match_all('/' . self::EMAIL_PATTERN . '/i', $line, $matches) > 0) {
                foreach ($matches[0] as $email) {
                    $email = strtolower($email);
                    if (isset($seen[$email])) {
                        continue;
                    }
                    $seen[$email] = true;
                    $emails[] = $email;

                    // SA: at most 5 different emails (freemail_max_body_emails)
                    if (++$allCount >= 5) {
                        return null;
                    }
                }
            }
        }

        $fm = [];
        foreach ($emails as $email) {
            if ($this->isFreemail($email)) {
                $fm[] = $email;
            }
        }

        // SA: at most 3 different freemail addresses in the body
        if (count($fm) >= 3) {
            return null;
        }

        return $fm;
    }

    /** Raw value of a header (for check_illegal_chars); "ALL" returns all lines. */
    private function rawHeaderValue(NormalizedMessage $m, string $header): string
    {
        return implode("\n", $this->context($m)->get(trim($header) . ':raw'));
    }

    /**
     * Parses an RFC 822 date like SA::Util::parse_rfc822_date().
     */
    private function parseRfc822Date(string $date): ?int
    {
        $s = ' ' . $date . ' ';
        $s = preg_replace('/, */', ' ', $s) ?? $s;
        $s = preg_replace('/\s+/', ' ', $s) ?? $s;

        $dd = null;
        $mon = null;
        $yyyyRaw = null;

        if (preg_match('/ (\d+) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{4}) /i', $s, $m) === 1) {
            $dd = (int) $m[1];
            $mon = strtolower($m[2]);
            $yyyyRaw = $m[3];
            $s = preg_replace('/' . preg_quote($m[0], '/') . '/', ' ', $s, 1) ?? $s;
        } elseif (preg_match('/ (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +(\d+) \d+:\d+:\d+ (\d{4}) /i', $s, $m) === 1) {
            $dd = (int) $m[2];
            $mon = strtolower($m[1]);
            $yyyyRaw = $m[3];
            $s = preg_replace('/' . preg_quote($m[0], '/') . '/', ' ', $s, 1) ?? $s;
        } elseif (preg_match('/ (\d+) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{2,3}) /i', $s, $m) === 1) {
            $dd = (int) $m[1];
            $mon = strtolower($m[2]);
            $yyyyRaw = $m[3];
            $s = preg_replace('/' . preg_quote($m[0], '/') . '/', ' ', $s, 1) ?? $s;
        } else {
            return null;
        }

        $yyyy = (int) $yyyyRaw;
        if ($yyyyRaw !== null) {
            $yearLen = strlen($yyyyRaw);
            if ($yearLen === 2 && $yyyy < 50) {
                $yyyy += 2000;
            } elseif ($yearLen !== 4) {
                $yyyy += 1900;
            }
        }

        $hh = 0;
        $mm = 0;
        $ss = 0;
        if (preg_match('/ (\d?\d):(\d\d)(?::(\d\d))? /', $s, $tm) === 1) {
            $hh = (int) $tm[1];
            $mm = (int) $tm[2];
            $ss = isset($tm[3]) && $tm[3] !== '' ? (int) $tm[3] : 0;
        }

        $tz = '-0000';
        if (preg_match('/ ([-+]\d{4}) /', $s, $tzm) === 1) {
            $tz = $tzm[1];
        } elseif (preg_match('/\b([A-Z]{2,4}(?:-DST)?)\b/', $s, $tzm) === 1 && isset(self::SA_TIMEZONES[$tzm[1]])) {
            $tz = self::SA_TIMEZONES[$tzm[1]];
        }

        $months = ['jan' => 1, 'feb' => 2, 'mar' => 3, 'apr' => 4, 'may' => 5, 'jun' => 6,
            'jul' => 7, 'aug' => 8, 'sep' => 9, 'oct' => 10, 'nov' => 11, 'dec' => 12];
        $month = $months[$mon] ?? 1;

        $ss = min($ss, 59);
        $mm = min($mm, 59);
        $hh = min($hh, 23);

        $maxDay = 31;
        if (in_array($month, [4, 6, 9, 11], true)) {
            $maxDay = 30;
        } elseif ($month === 2) {
            $leap = ($yyyy % 4 === 0) && (($yyyy % 100 !== 0) || ($yyyy % 400 === 0));
            $maxDay = $leap ? 29 : 28;
        }
        if ($dd > $maxDay) {
            $dd = 1;
            $month++;
            if ($month > 12) {
                $month = 1;
                $yyyy++;
            }
        }

        if ($yyyy > 2037) {
            $yyyy = 2037;
        } elseif ($yyyy < 1970) {
            $yyyy = 1970;
        }

        $time = gmmktime($hh, $mm, $ss, $month, $dd, $yyyy);
        if ($time === false) {
            return null;
        }

        if (preg_match('/^([-+])(\d\d)(\d\d)$/', $tz, $tzm) === 1) {
            $offset = (((int) $tzm[2]) * 60 + (int) $tzm[3]) * 60;
            if ($tzm[1] === '-') {
                $time += $offset;
            } elseif ($time < $offset) {
                $time = 0;
            } else {
                $time -= $offset;
            }
        }

        return $time;
    }

    /**
     * Difference between the Date header and the closest Received date
     * (seconds; positive = the date is in the future).
     */
    private function dateDiffForMessage(NormalizedMessage $m): int
    {
        $dateTime = null;
        foreach (['resent-date', 'date'] as $header) {
            foreach ($this->headerValuesStatic($m, $header) as $value) {
                if (trim((string) $value) === '') {
                    continue;
                }
                $parsed = $this->parseRfc822Date((string) $value);
                if ($parsed !== null) {
                    $dateTime = $parsed;
                    break 2;
                }
            }
        }
        if ($dateTime === null) {
            return 0;
        }

        $receivedTimes = [];
        foreach ($this->headerValuesStatic($m, 'received') as $rcvd) {
            $rcvd = (string) $rcvd;
            if (preg_match('/(\s.?\d+ \S\S\S \d+ \d+:\d+:\d+ \S+)/', $rcvd, $rm) === 1) {
                $parsed = $this->parseRfc822Date($rm[1]);
                if ($parsed !== null) {
                    $receivedTimes[] = $parsed;
                }
            }
        }
        if ($receivedTimes === []) {
            return 0;
        }

        $diffs = [];
        foreach ($receivedTimes as $t) {
            $diffs[] = $dateTime - $t;
        }
        // SA: if the last Received header has no difference, it is ignored
        if (count($diffs) > 1 && $diffs[count($diffs) - 1] === 0) {
            array_pop($diffs);
        }

        usort($diffs, static fn(int $a, int $b): int => abs($a) <=> abs($b));
        return $diffs[0];
    }

    private const SA_TIMEZONES = [
        'UT' => '+0000', 'UTC' => '+0000',
        'NDT' => '-0230', 'AST' => '-0400', 'ADT' => '-0300', 'NST' => '-0330',
        'EST' => '-0500', 'EDT' => '-0400', 'CST' => '-0600', 'CDT' => '-0500',
        'MST' => '-0700', 'MDT' => '-0600', 'PST' => '-0800', 'PDT' => '-0700',
        'HST' => '-1000', 'AKST' => '-0900', 'AKDT' => '-0800',
        'HADT' => '-0900', 'HAST' => '-1000',
        'GMT' => '+0000', 'BST' => '+0100', 'IST' => '+0100',
        'WET' => '+0000', 'WEST' => '+0100', 'CET' => '+0100', 'CEST' => '+0200',
        'EET' => '+0200', 'EEST' => '+0300', 'MSK' => '+0300', 'MSD' => '+0400',
        'MET' => '+0100', 'MEZ' => '+0100', 'MEST' => '+0200', 'MESZ' => '+0200',
        'BRST' => '-0200', 'BRT' => '-0300',
        'AEST' => '+1000', 'AEDT' => '+1100', 'ACST' => '+0930', 'ACDT' => '+1030',
        'AWST' => '+0800', 'NZST' => '+1200', 'NZDT' => '+1300',
        'JST' => '+0900', 'KST' => '+0900', 'HKT' => '+0800', 'SGT' => '+0800',
        'PHT' => '+0800', 'IDT' => '+0300',
    ];

    private function headerValueStatic(NormalizedMessage $m, string $name): string
    {
        return implode(', ', $this->context($m)->get(strtolower($name) === 'all' ? 'ALL' : $name));
    }

    private function headerValuesStatic(NormalizedMessage $m, string $hdr): array
    {
        return $this->context($m)->get(trim($hdr));
    }

    private function decodedBodyTextArray(NormalizedMessage $m): array
    {
        return $this->context($m)->rawbody();
    }

    private function uppercaseRatio(string $text): float
    {
        $text = preg_replace('/[^\x20-\x7E]+/', '', $text) ?? '';
        if ($text === '') {
            return 0.0;
        }
        $len = strlen($text);
        $lower = 0;
        $upper = 0;
        for ($i = 0; $i < $len; $i++) {
            $c = $text[$i];
            if ($c >= 'A' && $c <= 'Z') {
                $upper++;
            } elseif ($c >= 'a' && $c <= 'z') {
                $lower++;
            }
        }
        if ($upper + $lower === 0) {
            return 0.0;
        }
        return 100.0 * $upper / ($upper + $lower);
    }

    /**
     * Evaluates comparisons such as "> 5" from the rule files, deliberately without
     * PHP evaluation: rule files are downloaded data.
     */
    private static function compare(float $value, string $expr): bool
    {
        if (preg_match('/^\s*(==|!=|<=|>=|<|>)\s*(-?(?:\d+(?:\.\d+)?|\.\d+))\s*$/', $expr, $m) !== 1) {
            return false;
        }
        $limit = (float) $m[2];

        return match ($m[1]) {
            '==' => $value === $limit,
            '!=' => $value !== $limit,
            '<=' => $value <= $limit,
            '>=' => $value >= $limit,
            '<'  => $value < $limit,
            '>'  => $value > $limit,
        };
    }

    private function compileRawRegex(string $regex): ?string
    {
        $regex = trim($regex);
        if (preg_match('/^\/(.*)\/([a-z]*)$/', $regex, $m) === 1) {
            $pattern = $m[1];
            $flags = $m[2];
            $re = '/' . $pattern . '/' . $flags;
            if (@preg_match($re, '') === false) {
                return null;
            }
            return $re;
        }
        $re = '/' . $regex . '/';
        if (@preg_match($re, '') === false) {
            return null;
        }
        return $re;
    }

    /** @return array<string,int|float> */
    private function mimeFlags(NormalizedMessage $m): array
    {
        return $this->context($m)->mimeStatus();
    }
}