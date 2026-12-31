<?php

declare(strict_types=1);

namespace App\Spam\SA;

/**
 * Reads and parses SpamAssassin .cf configuration files.
 *
 * Supports: header, body, rawbody, full, uri, meta, describe, score, tflags,
 * priority, replace_tag/pre/post/inter/rules/start/end, require_version,
 * ifplugin/ifhandler/if/else/endif, freemail_domains.
 */
final class ConfigParser
{
    /** @var array<string, Rule> */
    private array $rules = [];

    /** @var array<string, string> unchanged rule definitions (before ReplaceTags) */
    private array $rawDefinitions = [];

    /** @var array<string, string> */
    private array $descriptions = [];

    /** @var array<string, array<int, float>> */
    private array $scores = [];

    /** @var array<string, array<string, bool>> */
    private array $tflags = [];

    /** @var array<string, int> */
    private array $priorities = [];

    /** @var array<string, string> */
    private array $replaceTags = [];

    /** @var array<string, string> */
    private array $replacePre = [];

    /** @var array<string, string> */
    private array $replacePost = [];

    /** @var array<string, string> */
    private array $replaceInter = [];

    /** @var array<string, bool> */
    private array $replaceRules = [];

    private string $replaceStart = '<';

    private string $replaceEnd = '>';

    /** @var array<string, bool> freemail domains from 20_freemail_domains.cf */
    private array $freemailDomains = [];

    /**
     * Welcome lists per kind ("def_auth", "dkim", "spf", …):
     * address pattern => permitted signing domains ("" = domain of the sender address).
     *
     * @var array<string, array<string, array<int,string>>>
     */
    private array $welcomeLists = [];

    /** @var array<string, array<int,string>> enlist_addrlist: list name => address pattern */
    private array $addressLists = [];

    /** @var array<string, array<string,bool>> enlist_uri_host: list name => host => counts (false with "!") */
    private array $hostLists = [];

    /** @var array<string, array{zone:string,type:string,subtest:string,flags?:array<string,bool>}> URI blocklists */
    private array $uriLists = [];

    /** @var array<string, bool> domains that are not checked against URI lists */
    private array $uriSkip = [];

    /** @var array<int, array{active:bool,taken:bool,parentActive:bool}> */
    private array $ifStack = [];

    private bool $inactive = false;

    /** @var array<string, bool> short name (lowercase) => present */
    private array $plugins = [];

    private string $version;

    /** Directory of the file currently being read (for relative includes) */
    private string $currentDir = '';

    /** Stack of realpaths against include loops (loop protection) */
    private array $includeStack = [];

    /**
     * @param array<int,string> $plugins short names of the plugins considered available
     */
    public function __construct(array $plugins = [], string $version = '4.000004')
    {
        foreach ($plugins as $plugin) {
            $plugin = str_replace('\\', '::', trim((string) $plugin));
            $pos = strrpos($plugin, '::');
            $short = strtolower($pos === false ? $plugin : substr($plugin, $pos + 2));
            $this->plugins[$short] = true;
        }
        $this->version = $version;
    }

    public function parseString(string $content): void
    {
        $this->finalized = false;
        $lines = explode("\n", $content);
        $multilineBuffer = '';

        foreach ($lines as $line) {
            $line = rtrim($line, "\r");

            // Remove comments as Mail::SpamAssassin::Conf::Parser does: every unescaped "#";
            // "\\#" stands for a real hash character.
            if (str_contains($line, '#')) {
                $line = preg_replace('/(?<!\\\\)#.*$/', '', $line) ?? $line;
                $line = str_replace('\\#', '#', $line);
            }
            $line = trim($line);

            if ($line === '') {
                continue;
            }

            // include <file> -> parse recursively relative to the current file
            if (preg_match('/^include\s+(\S+)$/i', $line, $m) === 1) {
                $this->handleInclude($m[1]);
                continue;
            }

            if (str_ends_with($line, '\\')) {
                $multilineBuffer .= rtrim(substr($line, 0, -1)) . ' ';
                continue;
            }

            if ($multilineBuffer !== '') {
                $line = $multilineBuffer . $line;
                $multilineBuffer = '';
            }

            if ($this->handleControlFlow($line)) {
                continue;
            }

            if ($this->inactive) {
                continue;
            }

            // replace_* directives (not a rule name)
            if (preg_match('/^replace_tag\s+(\S+)\s+(.+)$/i', $line, $m) === 1) {
                $this->replaceTags[$m[1]] = trim($m[2]);
                continue;
            }
            if (preg_match('/^replace_pre\s+(\S+)\s+(.+)$/i', $line, $m) === 1) {
                $this->replacePre[$m[1]] = trim($m[2]);
                continue;
            }
            if (preg_match('/^replace_post\s+(\S+)\s+(.+)$/i', $line, $m) === 1) {
                $this->replacePost[$m[1]] = trim($m[2]);
                continue;
            }
            if (preg_match('/^replace_inter\s+(\S+)\s+(.+)$/i', $line, $m) === 1) {
                $this->replaceInter[$m[1]] = trim($m[2]);
                continue;
            }
            if (preg_match('/^replace_start\s+(\S+)\s*$/i', $line, $m) === 1) {
                $this->replaceStart = $m[1];
                continue;
            }
            if (preg_match('/^replace_end\s+(\S+)\s*$/i', $line, $m) === 1) {
                $this->replaceEnd = $m[1];
                continue;
            }
            if (preg_match('/^replace_rules\s+(.+)$/i', $line, $m) === 1) {
                foreach (preg_split('/\s+/', trim($m[1])) ?: [] as $ruleName) {
                    if ($ruleName !== '') {
                        $this->replaceRules[$ruleName] = true;
                    }
                }
                continue;
            }
            if (preg_match('/^freemail_domains\s+(.+)$/i', $line, $m) === 1) {
                foreach (preg_split('/\s+/', trim($m[1])) ?: [] as $domain) {
                    $domain = strtolower(trim($domain));
                    if ($domain !== '') {
                        $this->freemailDomains[$domain] = true;
                    }
                }
                continue;
            }

            if (preg_match('/^enlist_(addrlist|uri_host)\s+\(([^)]+)\)\s+(.+)$/i', $line, $m) === 1) {
                foreach (preg_split('/\s+/', strtolower(trim($m[3]))) ?: [] as $item) {
                    if (strtolower($m[1]) === 'addrlist') {
                        $this->addressLists[$m[2]][] = $item;
                    } else {
                        $this->hostLists[$m[2]][ltrim($item, '!')] = !str_starts_with($item, '!');
                    }
                }
                continue;
            }

            if (preg_match('/^(def_)?(?:welcomelist|whitelist)_(auth|from_dkim|from_spf)\s+(.+)$/i', $line, $m) === 1) {
                $kind = strtolower(($m[1] !== '' ? 'def_' : '') . str_replace('from_', '', $m[2]));
                $items = preg_split('/\s+/', strtolower(trim($m[3]))) ?: [];
                if (str_ends_with($kind, 'dkim')) {
                    // "address pattern [signing domain]"
                    $this->welcomeLists[$kind][$items[0]][] = $items[1] ?? '';
                } else {
                    foreach ($items as $pattern) {
                        $this->welcomeLists[$kind][$pattern][] = '';
                    }
                }
                continue;
            }
            if (preg_match('/^uridnsbl_skip_domain\s+(.+)$/i', $line, $m) === 1) {
                foreach (preg_split('/\s+/', strtolower(trim($m[1]))) ?: [] as $domain) {
                    $this->uriSkip[$domain] = true;
                }
                continue;
            }
            if (preg_match('/^urirhs(?:sub|bl)\s+(\w+)\s+(\S+)\s+(A|TXT)(?:\s+(\S+))?\s*$/i', $line, $m) === 1) {
                $this->uriLists[$m[1]] = ['zone' => $m[2], 'type' => strtoupper($m[3]), 'subtest' => $m[4] ?? ''];
                continue;
            }

            // Process directives
            if (preg_match('/^([a-z_]+)\s+([A-Z0-9_-]+)\s+(.+)$/i', $line, $matches) !== 1) {
                continue;
            }

            $directive = strtolower($matches[1]);
            $ruleName = $matches[2];
            $args = trim($matches[3]);

            switch ($directive) {
                case 'mimeheader':
                case 'header':
                case 'body':
                case 'rawbody':
                case 'full':
                case 'uri':
                case 'meta':
                    $this->rawDefinitions[$ruleName] = $args;
                    $this->rules[$ruleName] = new Rule(
                        name: $ruleName,
                        type: $directive,
                        definition: $args
                    );
                    break;

                case 'describe':
                    $this->descriptions[$ruleName] = trim($args, '"\'');
                    break;

                case 'score':
                    $this->parseScore($ruleName, $args);
                    break;

                case 'tflags':
                    $flags = preg_split('/\s+/', $args);
                    if ($flags !== false) {
                        foreach ($flags as $flag) {
                            if ($flag !== '') {
                                $this->tflags[$ruleName][$flag] = true;
                            }
                        }
                    }
                    break;

                case 'priority':
                    $this->priorities[$ruleName] = (int) $args;
                    break;
            }
        }
    }

    /**
     * include support: resolves the path relative to the directory of the file
     * currently being parsed. Validates the path (character set as in sa-update),
     * prevents loops and limits the depth.
     */
    private function handleInclude(string $target): void
    {
        // Character set as in sa-update taint_safe_archive_extract: ^[-\.\,\/a-zA-Z0-9_]+$
        if (preg_match('/^[-.\\,\\/a-zA-Z0-9_]+$/', $target) !== 1) {
            throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.include_invalid_path', 'include: invalid path: %s'), $target));
        }
        if (str_contains($target, '..')) {
            throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.include_path_with_not_allowed', 'include: path with ".." not allowed: %s'), $target));
        }

        if (count($this->includeStack) >= 16) {
            throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.include_nesting_depth_exceeded_at', 'include: nesting depth exceeded at: %s'), $target));
        }

        $filePath = $this->currentDir !== '' ? $this->currentDir . '/' . $target : $target;
        if (!is_file($filePath)) {
            throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.include_file_not_found', 'include: file not found: %s'), $target));
        }

        $real = realpath($filePath);
        if ($real === false || !is_file($real)) {
            throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.include_path_cannot_be_resolved', 'include: path cannot be resolved: %s'), $target));
        }
        if (in_array($real, $this->includeStack, true)) {
            throw new \RuntimeException(sprintf(\App\Support\Lang::t('x.include_loop_detected', 'include: loop detected: %s'), $target));
        }

        $this->includeStack[] = $real;
        $prevDir = $this->currentDir;
        $this->currentDir = dirname($real);
        $this->parseFile($real);
        $this->currentDir = $prevDir;
        array_pop($this->includeStack);
    }

    /**
     * Parses "score RULE v1 [v2 v3 v4]" including relative scores "(n)".
     */
    private function parseScore(string $ruleName, string $args): void
    {
        $parts = preg_split('/\s+/', trim($args)) ?: [];
        if ($parts === []) {
            return;
        }

        // Accept only numeric values or relative values "(n)".
        $values = [];
        $relative = [];
        foreach ($parts as $part) {
            if (preg_match('/^\(([+-]?(?:\d+(?:\.\d*)?|\.\d+))\)$/', $part, $m) === 1) {
                $values[] = (float) $m[1];
                $relative[] = true;
            } elseif (preg_match('/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/', $part) === 1) {
                $values[] = (float) $part;
                $relative[] = false;
            } else {
                // Ignore comments or invalid tokens
                break;
            }
        }

        $count = count($values);
        if ($count !== 1 && $count !== 4) {
            return;
        }

        if ($count === 1) {
            $current = $this->scores[$ruleName] ?? [1.0, 1.0, 1.0, 1.0];
            if ($relative[0]) {
                $delta = $values[0];
                $this->scores[$ruleName] = array_map(
                    static fn(float $v): float => $v + $delta,
                    $current
                );
            } else {
                $this->scores[$ruleName] = array_fill(0, 4, $values[0]);
            }
            return;
        }

        $current = $this->scores[$ruleName] ?? [1.0, 1.0, 1.0, 1.0];
        $result = [];
        for ($i = 0; $i < 4; $i++) {
            $result[$i] = $relative[$i]
                ? (float) ($current[$i] ?? 1.0) + $values[$i]
                : $values[$i];
        }
        $this->scores[$ruleName] = $result;
    }

    public function parseFile(string $filePath): void
    {
        if (is_file($filePath)) {
            $this->currentDir = dirname($filePath);
            $content = file_get_contents($filePath);
            if ($content !== false) {
                $this->parseString($content);
            }
        }
    }

    /**
     * @param array<int,string> $filePaths
     */
    public function parseFiles(array $filePaths): void
    {
        foreach ($filePaths as $filePath) {
            $this->parseFile($filePath);
        }
    }

    /**
     * Applies the ReplaceTags substitution to a rule definition.
     *
     * Port of Mail::SpamAssassin::Plugin::ReplaceTags::replace_regexp().
     */
    private function replaceRegexp(string $re): string
    {
        $start = $this->replaceStart;
        $end = $this->replaceEnd;
        $startQ = preg_quote($start, '/');
        $endQ = preg_quote($end, '/');

        $passes = 0;
        $doagain = true;

        while ($doagain && $passes <= 5) {
            $doagain = false;
            $passes++;
            $preName = null;
            $postName = null;
            $interName = null;

            if (preg_match('/' . $startQ . 'pre (.+?)' . $endQ . '/', $re, $m) === 1) {
                $preName = $m[1];
                $re = (string) preg_replace('/' . $startQ . 'pre .+?' . $endQ . '/', '', $re, 1);
            }
            if (preg_match('/' . $startQ . 'post (.+?)' . $endQ . '/', $re, $m) === 1) {
                $postName = $m[1];
                $re = (string) preg_replace('/' . $startQ . 'post .+?' . $endQ . '/', '', $re, 1);
            }
            if (preg_match('/' . $startQ . 'inter (.+?)' . $endQ . '/', $re, $m) === 1) {
                $interName = $m[1];
                $re = (string) preg_replace('/' . $startQ . 'inter .+?' . $endQ . '/', '', $re, 1);
            }

            // Split into text and tag tokens; between adjacent tags an empty string results
            // (like Perl's split with a capture group).
            $tokens = preg_split('/(<[^<>]+>)/', $re, -1, PREG_SPLIT_DELIM_CAPTURE);
            if ($tokens === false) {
                $tokens = [$re];
            }

            if ($preName !== null && isset($this->replacePre[$preName]) && $this->replacePre[$preName] !== '') {
                $pre = $this->replacePre[$preName];
                foreach ($tokens as $i => $token) {
                    if (preg_match('/<[^<>]+>/', $token) === 1) {
                        $tokens[$i] = (string) preg_replace('/<[^<>]+>/', $pre . '$0', $token, 1);
                    }
                }
            }
            if ($postName !== null && isset($this->replacePost[$postName]) && $this->replacePost[$postName] !== '') {
                $post = $this->replacePost[$postName];
                foreach ($tokens as $i => $token) {
                    if (preg_match('/<[^<>]+>/', $token) === 1) {
                        $tokens[$i] = (string) preg_replace('/(<[^<>]+>)/', '$1' . $post, $token);
                    }
                }
            }
            if ($interName !== null && isset($this->replaceInter[$interName]) && $this->replaceInter[$interName] !== '') {
                $inter = $this->replaceInter[$interName];
                foreach ($tokens as $i => $token) {
                    if ($token === '') {
                        $tokens[$i] = $inter;
                    }
                }
            }

            foreach ($tokens as $i => $token) {
                if (preg_match('/' . $startQ . '(.+?)' . $endQ . '/', $token, $m) !== 1) {
                    continue;
                }
                $tagName = $m[1];
                if ($tagName === '' || !array_key_exists($tagName, $this->replaceTags)) {
                    continue;
                }
                $replacement = $this->replaceTags[$tagName];
                if ($replacement === '') {
                    continue;
                }
                $tokens[$i] = str_replace($start . $tagName . $end, $replacement, $token);
                if (!$doagain && preg_match('/<[^>]+>/', $replacement) === 1) {
                    $doagain = true;
                }
            }

            $re = implode('', $tokens);
        }

        return $re;
    }

    private function handleControlFlow(string $line): bool
    {
        if (preg_match('/^endif\b/i', $line) === 1) {
            if ($this->ifStack !== []) {
                array_pop($this->ifStack);
            }
            $this->recomputeActive();
            return true;
        }

        if (preg_match('/^else\b/i', $line) === 1) {
            if ($this->ifStack !== []) {
                $top = &$this->ifStack[count($this->ifStack) - 1];
                if ($top['taken']) {
                    $top['active'] = false;
                } else {
                    $top['active'] = true;
                    $top['taken'] = true;
                }
                unset($top);
                $this->recomputeActive();
            }
            return true;
        }

        if (preg_match('/^(?:ifplugin|ifhandler)\s+(\S+)/i', $line, $m) === 1) {
            $this->pushCondition($this->pluginAvailable($m[1]));
            return true;
        }

        if (preg_match('/^if\b\s*(.+)$/i', $line, $m) === 1) {
            $this->pushCondition($this->evaluateCondition($m[1]));
            return true;
        }

        if (preg_match('/^require_version\s+(\S+)/i', $line) === 1) {
            return true;
        }

        return false;
    }

    private function pushCondition(bool $result): void
    {
        $parentActive = !$this->inactive;
        $this->ifStack[] = [
            'active'       => $parentActive && $result,
            'taken'        => $parentActive && $result,
            'parentActive' => $parentActive,
        ];
        $this->recomputeActive();
    }

    private function recomputeActive(): void
    {
        $active = true;
        foreach ($this->ifStack as $frame) {
            if (!$frame['parentActive'] || !$frame['active']) {
                $active = false;
                break;
            }
        }
        $this->inactive = !$active;
    }

    private function pluginAvailable(string $class): bool
    {
        $class = str_replace('\\', '::', trim($class));
        $pos = strrpos($class, '::');
        $short = strtolower($pos === false ? $class : substr($class, $pos + 2));
        return isset($this->plugins[$short]);
    }

    /**
     * Evaluates an "if" condition: plugin(), can(), has(), version,
     * local_tests_only, comparisons as well as !, &&, || and parentheses.
     * Deliberately without eval(): rule files are downloaded data.
     */
    private function evaluateCondition(string $expr): bool
    {
        preg_match_all('/(plugin|can|has)\s*\(\s*([\w:]+)\s*\)|&&|\|\||<=|>=|==|!=|[!<>()]|\d+(?:\.\d+)?|\w+|\S/', $expr, $tokens, PREG_SET_ORDER);
        $pos = 0;
        $result = $this->conditionOr($tokens, $pos);

        return $pos === count($tokens) && (bool) $result;
    }

    private function conditionOr(array $t, int &$pos): float
    {
        $value = $this->conditionAnd($t, $pos);
        while (($t[$pos][0] ?? '') === '||') {
            $pos++;
            $right = $this->conditionAnd($t, $pos);
            $value = (float) ($value || $right);
        }

        return $value;
    }

    private function conditionAnd(array $t, int &$pos): float
    {
        $value = $this->conditionCompare($t, $pos);
        while (($t[$pos][0] ?? '') === '&&') {
            $pos++;
            $right = $this->conditionCompare($t, $pos);
            $value = (float) ($value && $right);
        }

        return $value;
    }

    private function conditionCompare(array $t, int &$pos): float
    {
        $value = $this->conditionValue($t, $pos);
        $op = $t[$pos][0] ?? '';
        if (in_array($op, ['<', '>', '<=', '>=', '==', '!='], true)) {
            $pos++;
            $right = $this->conditionValue($t, $pos);
            $value = (float) match ($op) {
                '<'  => $value < $right,
                '>'  => $value > $right,
                '<=' => $value <= $right,
                '>=' => $value >= $right,
                '==' => $value === $right,
                '!=' => $value !== $right,
            };
        }

        return $value;
    }

    private function conditionValue(array $t, int &$pos): float
    {
        $token = $t[$pos] ?? null;
        if ($token === null) {
            return 0.0;
        }
        $pos++;
        if ($token[0] === '!') {
            return (float) !$this->conditionValue($t, $pos);
        }
        if ($token[0] === '(') {
            $value = $this->conditionOr($t, $pos);
            if (($t[$pos][0] ?? '') === ')') {
                $pos++;
            }

            return $value;
        }
        if (isset($token[2])) {
            return (float) ($token[1] === 'plugin' ? $this->pluginAvailable($token[2]) : $this->featureAvailable($token[2]));
        }
        if ($token[0] === 'version') {
            return (float) $this->version;
        }

        return is_numeric($token[0]) ? (float) $token[0] : 0.0;
    }

    /** can()/has(): capabilities of SpamAssassin that this port brings along. */
    private function featureAvailable(string $name): bool
    {
        if (preg_match('/^Mail::SpamAssassin::Conf::(?:feature_|compat_|perl_min_version_)(\w+)$/', $name, $m) === 1) {
            return !in_array($m[1], ['geodb', 'dns_local_ports_permit_avoid', 'edns'], true);
        }
        if (preg_match('/^(Mail::SpamAssassin::Plugin::\w+)::has_(\w+)$/', $name, $m) === 1) {
            return $this->pluginAvailable($m[1])
                && in_array($m[2], ['check_body_length', 'check_for_ascii_text_illegal', 'check_abundant_unicode_ratio'], true);
        }

        return false;
    }

    private bool $finalized = false;

    private function finalize(): void
    {
        if ($this->finalized) {
            return;
        }
        $this->finalized = true;
        foreach ($this->rules as $name => $rule) {
            $raw = $this->rawDefinitions[$name] ?? $rule->definition;

            if (isset($this->replaceRules[$name])) {
                $definition = $this->replaceRegexp($raw);
                if (!self::compiles($definition)) {
                    $definition = $this->replaceWithSubroutines($raw);
                }
            } else {
                $definition = $raw;
            }
            $rule->definition = $definition;

            // Scores: explicitly set, otherwise 1.0 or 0.01 for T_ rules, with a negative
            // sign for exonerating rules (tflags nice).
            if (isset($this->scores[$name])) {
                $rule->scores = $this->scores[$name];
            } else {
                $default = $rule->isTestrule() ? 0.01 : 1.0;
                if (isset($this->tflags[$name]['nice'])) {
                    $default = -$default;
                }
                $rule->scores = array_fill(0, 4, $default);
            }

            if (isset($this->descriptions[$name])) {
                $rule->description = $this->descriptions[$name];
            }
            if (isset($this->tflags[$name])) {
                $rule->tflags = $this->tflags[$name];
            }
            if (isset($this->priorities[$name])) {
                $rule->priority = $this->priorities[$name];
            }
        }
    }

    /**
     * Written out, some patterns are larger than PCRE allows. Then each tag is
     * defined only once and called as a subroutine in the pattern.
     */
    private function replaceWithSubroutines(string $raw): string
    {
        $original = $this->replaceTags;
        $names = [];
        foreach ($original as $tag => $value) {
            $names[$tag] = 'sa_' . count($names);
            $this->replaceTags[$tag] = '(?&' . $names[$tag] . ')';
        }
        $definition = $this->replaceRegexp($raw);

        // Only define the tags needed, including those nested in them.
        $defines = [];
        $queue = [$definition];
        $tagByName = array_flip($names);
        while ($queue !== []) {
            preg_match_all('/\(\?&(sa_\d+)\)/', (string) array_pop($queue), $calls);
            foreach ($calls[1] as $name) {
                if (!isset($defines[$name])) {
                    $defines[$name] = $this->replaceRegexp('<' . $tagByName[$name] . '>');
                    // Resolve self-calls: the tag itself is written out.
                    $defines[$name] = str_replace('(?&' . $name . ')', $original[$tagByName[$name]], $defines[$name]);
                    $queue[] = $defines[$name];
                }
            }
        }
        $this->replaceTags = $original;

        $group = '(?(DEFINE)';
        foreach ($defines as $name => $pattern) {
            $group .= '(?<' . $name . '>' . $pattern . ')';
        }
        $group .= ')';

        // Append at the end, so that the numbers of existing groups stay.
        return preg_replace_callback(
            '/^(.*)(\/[a-z]*)$/s',
            static fn(array $m): string => $m[1] . $group . $m[2],
            $definition
        ) ?? $raw;
    }

    /** Checks the pattern part of a rule definition ("Header =~ /…/" or "/…/"). */
    private static function compiles(string $definition): bool
    {
        $regex = Engine::parseRegex((string) preg_replace('/^[\w.:-]+\s*[=!]~\s*/', '', $definition));

        return $regex === null || @preg_match($regex, '') !== false;
    }

    /**
     * @return array<string, Rule>
     */
    public function getRules(): array
    {
        $this->finalize();
        return $this->rules;
    }

    /**
     * @return array<string, bool>
     */
    public function getFreemailDomains(): array
    {
        return $this->freemailDomains;
    }

    /** @return array<string, array<int,string>> */
    public function getAddressLists(): array
    {
        return $this->addressLists;
    }

    /** @return array<string, array<string,bool>> */
    public function getHostLists(): array
    {
        return $this->hostLists;
    }

    /** @return array<string, array<string, array<int,string>>> */
    public function getWelcomeLists(): array
    {
        return $this->welcomeLists;
    }

    /** @return array<string, array{zone:string,type:string,subtest:string,flags:array<string,bool>}> */
    public function getUriLists(): array
    {
        $lists = [];
        foreach ($this->uriLists as $name => $list) {
            $lists[$name] = $list + ['flags' => $this->tflags[$name] ?? []];
        }

        return $lists;
    }

    /** @return array<string, bool> */
    public function getUriSkipDomains(): array
    {
        return $this->uriSkip;
    }

    public function getDescription(string $ruleName): string
    {
        return $this->descriptions[$ruleName] ?? '';
    }
}
