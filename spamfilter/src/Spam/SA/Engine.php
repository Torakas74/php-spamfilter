<?php

declare(strict_types=1);

namespace App\Spam\SA;

use App\Imap\NormalizedMessage;

/**
 * The actual SpamAssassin evaluation engine in PHP.
 */
final class Engine
{
    /** @var array<string, Rule> */
    private array $rules = [];

    private EvalRegistry $evals;

    public function __construct(?ConfigParser $parser = null, ?EvalRegistry $evals = null)
    {
        if ($parser !== null) {
            $this->rules = $parser->getRules();
        }
        $this->evals = $evals ?? new EvalRegistry();
        if ($parser !== null) {
            $this->evals->setFreemailDomains($parser->getFreemailDomains());
            $this->evals->setWelcomeLists($parser->getWelcomeLists());
            $this->evals->setLists($parser->getAddressLists(), $parser->getHostLists());
        }
    }

    public function addRule(Rule $rule): void
    {
        $this->rules[$rule->name] = $rule;
    }

    public function evals(): EvalRegistry
    {
        return $this->evals;
    }

    /**
     * Rates a message.
     *
     * @param int|null $scoreset 0 = without network and Bayes, 1 = with network; null chooses a suitable one
     * @return array{score: float, hits: array<string, float>, all_values: array<string, mixed>, report: string}
     */
    public function check(NormalizedMessage $message, ?int $scoreset = null): array
    {
        $scoreset ??= $this->evals->usesDns() ? 1 : 0;
        $context = MessageContext::fromMessage($message);
        $this->evals->setContext($context);

        /** @var array<string, int|float|bool> $values rule name => number of hits or result */
        $values = [];
        $totalScore = 0.0;
        $hits = [];

        foreach ($this->rules as $rule) {
            if ($rule->isSubrule()) {
                // Sub-rules are only computed when a meta rule needs them.
                continue;
            }
            $score = $rule->getScore($scoreset);
            if ($score == 0.0) {
                continue;
            }
            if ($this->isTruthy($this->value($rule->name, $message, $context, $values))) {
                $totalScore += $score;
                $hits[$rule->name] = $score;
            }
        }

        return [
            'score'      => round($totalScore, 3),
            'hits'       => $hits,
            'all_values' => $values,
            'report'     => '',
        ];
    }

    /**
     * Value of a rule; undefined rules count as 0, as in the original.
     *
     * @param array<string, mixed> $values
     */
    private function value(string $name, NormalizedMessage $message, MessageContext $context, array &$values): mixed
    {
        if (array_key_exists($name, $values)) {
            return $values[$name];
        }
        $rule = $this->rules[$name] ?? null;
        $values[$name] = 0; // breaks cyclic dependencies
        if ($rule === null) {
            return 0;
        }

        return $values[$name] = $rule->type === Rule::TYPE_META
            ? $this->evaluateMeta($rule, $message, $context, $values)
            : $this->evaluateRule($rule, $message, $context);
    }

    private function isTruthy(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }
        if (is_numeric($value)) {
            return (float) $value != 0.0;
        }
        return !empty($value);
    }

    private function evaluateRule(Rule $rule, NormalizedMessage $message, MessageContext $context): int|bool
    {
        $def = trim($rule->definition);
        // "%{NAME}" refers to capture rules, which are not replicated.
        if ($def === '' || str_contains($def, '%{')) {
            return 0;
        }

        // Eval rule: eval:func('arg', ...)
        if (str_starts_with($def, 'eval:')) {
            return $this->isTruthy($this->evaluateEval(substr($def, 5), $message));
        }

        if ($rule->type === Rule::TYPE_HEADER) {
            if (str_starts_with($def, 'exists:')) {
                return $context->get(trim(substr($def, 7))) !== [];
            }

            return $this->evaluateHeaderRule($rule, $def, $context);
        }
        if ($rule->type === Rule::TYPE_MIMEHEADER) {
            return $this->evaluateMimeHeaderRule($rule, $def, $context);
        }

        $regex = self::parseRegex($def);
        if ($regex === null) {
            return 0;
        }

        $subjects = match ($rule->type) {
            Rule::TYPE_BODY    => $context->body(),
            Rule::TYPE_RAWBODY => $context->rawbody(),
            Rule::TYPE_URI     => $context->uris(),
            Rule::TYPE_FULL    => [$context->raw()],
            default            => [],
        };
        // tflags nosubject: the first body line is the subject.
        if ($rule->type === Rule::TYPE_BODY && isset($rule->tflags['nosubject'])) {
            $subjects = array_slice($subjects, 1);
        }

        return $this->match($rule, $regex, $subjects);
    }

    /**
     * Number of hits; without "tflags multiple" at most 1.
     *
     * @param array<int,string> $subjects
     */
    private function match(Rule $rule, string $regex, array $subjects): int
    {
        $multiple = isset($rule->tflags['multiple']);
        $max = 1;
        if ($multiple) {
            $max = 1000;
            foreach ($rule->tflags as $flag => $_) {
                if (str_starts_with($flag, 'maxhits=')) {
                    $max = (int) substr($flag, 8);
                }
            }
        }

        // Have faulty patterns translated only once, not once per line.
        static $valid = [];
        if (!($valid[$regex] ??= @preg_match($regex, '') !== false)) {
            return 0;
        }

        $count = 0;
        foreach ($subjects as $subject) {
            $n = $multiple ? @preg_match_all($regex, $subject) : @preg_match($regex, $subject);
            // A /u pattern fails on invalid UTF-8: then byte by byte without /u.
            if ($n === false && preg_last_error() === PREG_BAD_UTF8_ERROR) {
                $subject = mb_convert_encoding($subject, 'UTF-8', 'UTF-8');
                $n = $multiple ? @preg_match_all($regex, $subject) : @preg_match($regex, $subject);
            }
            $count += (int) $n;
            if ($count >= $max) {
                return $max;
            }
        }

        return $count;
    }

    private function evaluateHeaderRule(Rule $rule, string $def, MessageContext $context): int
    {
        if (preg_match('/^([\w.-]+(?::\w+)*)\s*(=~|!~)\s*(.+)$/s', $def, $matches) !== 1) {
            return 0;
        }
        [, $header, $operator, $rawRegex] = $matches;

        $unsetValue = null;
        if (preg_match('/\s*\[if-unset:\s*(.*)\]\s*$/', $rawRegex, $um) === 1) {
            $unsetValue = $um[1];
            $rawRegex = substr($rawRegex, 0, -strlen($um[0]));
        }

        $regex = self::parseRegex($rawRegex);
        if ($regex === null) {
            return 0;
        }

        $values = $context->get($header);
        if ($values === []) {
            $values = [$unsetValue ?? ''];
        }
        $value = implode("\n", $values);
        $count = $this->match($rule, $regex, [$value]);

        return $operator === '!~' ? (int) ($count === 0) : $count;
    }

    private function evaluateMimeHeaderRule(Rule $rule, string $def, MessageContext $context): int
    {
        if (preg_match('/^([\w.-]+)((?::\w+)*)\s*(=~|!~)\s*(.+)$/s', $def, $m) !== 1) {
            return 0;
        }
        [, $header, $mods, $operator, $rawRegex] = $m;
        $rawRegex = (string) preg_replace('/\s*\[if-unset:.*\]\s*$/', '', $rawRegex);
        $regex = self::parseRegex($rawRegex);
        if ($regex === null) {
            return 0;
        }

        $subjects = [];
        foreach ($context->parts() as $part) {
            foreach ($part['headers'][strtolower($header)] ?? [] as $value) {
                $subjects[] = str_contains($mods, 'raw') ? $value : \App\Imap\HeaderParser::decodeValue($value);
            }
        }
        $count = $this->match($rule, $regex, $subjects);

        return $operator === '!~' ? (int) ($count === 0) : $count;
    }

    /**
     * Converts "/pattern/mods" or "m{pattern}mods" into a PHP PCRE string.
     *
     * Supports identical delimiters (/.../, m!...! ) as well as bracket pairs
     * (m{...}, m(...), m<...>, m[...]).
     */
    public static function parseRegex(string $definition): ?string
    {
        $definition = trim($definition);
        if ($definition === '') {
            return null;
        }

        $body = $definition;
        if ($body[0] === 'm' && strlen($body) > 1) {
            $body = substr($body, 1);
        }

        $delim = $body[0];
        if (ctype_alnum($delim) || $delim === '\\' || ctype_space($delim)) {
            return null;
        }

        $pairs = ['{' => '}', '(' => ')', '<' => '>', '[' => ']'];
        $close = $pairs[$delim] ?? $delim;

        $rest = substr($body, 1);
        if (preg_match('/^(.*)' . preg_quote($close, '/') . '([a-zA-Z]*)$/s', $rest, $m) !== 1) {
            return null;
        }

        $pattern = $m[1];
        $mods = $m[2];

        // In SA rules "/" is already escaped as "\/". PHP PCRE does not need that and
        // would treat "\/" inside character classes as an error – therefore normalise
        // all "\/" to "/". Inside character classes (e.g. [\\/]) the escaped backslash
        // is kept.
        $pattern = self::normalizeSlashes($pattern);

        $regex = '/' . str_replace('/', '\\/', $pattern) . '/' . $mods;
        // Safety check: no code execution
        $regex = str_replace('(?{', '(?', $regex);
        // Perl allows "{,n}", older PCRE versions read that as text.
        $regex = preg_replace('/(?<!\\\\)\{,(\d+)\}/', '{0,$1}', $regex) ?? $regex;
        // Characters above 255 need UTF-8 mode.
        if (preg_match('/\\\\x\{[0-9a-fA-F]{3,}\}/', $regex) === 1 && !str_contains($mods, 'u')) {
            $regex .= 'u';
        }
        return $regex;
    }

    /**
     * Removes slash escapes ("\/" → "/"), but leaves a doubly escaped backslash
     * inside character classes ("[\\/]") untouched.
     */
    private static function normalizeSlashes(string $pattern): string
    {
        $out = '';
        $len = strlen($pattern);
        $inClass = false;
        for ($i = 0; $i < $len; $i++) {
            $ch = $pattern[$i];
            if ($ch === '\\' && $i + 1 < $len) {
                $next = $pattern[$i + 1];
                if ($next === '/') {
                    // "\/" → "/" (also valid in character classes)
                    $out .= '/';
                    $i++;
                    continue;
                }
                if ($next === '\\' && $inClass && $i + 2 < $len && $pattern[$i + 2] === '/') {
                    // "[\\/]" is kept as escaped backslash + slash
                    $out .= '\\\\/';
                    $i += 2;
                    continue;
                }
                $out .= $ch . $next;
                $i++;
                continue;
            }
            if ($ch === '[' && !$inClass) {
                $inClass = true;
            } elseif ($ch === ']' && $inClass) {
                $inClass = false;
            }
            $out .= $ch;
        }

        return $out;
    }

    private function evaluateEval(string $expr, NormalizedMessage $message): mixed
    {
        $expr = trim($expr);
        if (preg_match('/^([a-zA-Z_][a-zA-Z0-9_]*)\((.*)\)$/s', $expr, $m) !== 1) {
            // Function name only
            if (preg_match('/^[a-zA-Z_][a-zA-Z0-9_]*$/', $expr) === 1) {
                return $this->evals->call($expr, $message);
            }
            return false;
        }

        $fn = $m[1];
        $argsRaw = trim($m[2]);
        $args = [];
        if ($argsRaw !== '') {
            foreach (preg_split('/\s*,\s*/', $argsRaw) ?: [] as $arg) {
                $arg = trim($arg);
                if (preg_match('/^([\'"])(.*)\1$/s', $arg, $am) === 1) {
                    $args[] = $am[2];
                } else {
                    $args[] = $arg;
                }
            }
        }

        return $this->evals->call($fn, $message, $args);
    }

    /**
     * Evaluates a meta expression.
     *
     * @param array<string, mixed> $values
     */
    private function evaluateMeta(Rule $rule, NormalizedMessage $message, MessageContext $context, array &$values): mixed
    {
        $tokens = self::tokenizeMeta(trim($rule->definition));
        if ($tokens === null) {
            return 0;
        }
        foreach ($tokens as $token) {
            if ($token['type'] === 'rule') {
                $this->value($token['value'], $message, $context, $values);
            }
        }

        $pos = 0;

        return $this->parseBinary($tokens, $pos, $values);
    }

    /**
     * @return array<int, array{type:string, value:string}>|null
     */
    private static function tokenizeMeta(string $expr): ?array
    {
        $tokens = [];
        $len = strlen($expr);
        $i = 0;

        while ($i < $len) {
            $ch = $expr[$i];
            if (ctype_space($ch)) {
                $i++;
                continue;
            }

            // Multi-character operators
            $two = substr($expr, $i, 2);
            if (in_array($two, ['&&', '||', '<=', '>=', '==', '!='], true)) {
                $tokens[] = ['type' => 'op', 'value' => $two];
                $i += 2;
                continue;
            }

            if (str_contains('+-*/<>!()', $ch)) {
                $tokens[] = ['type' => 'op', 'value' => $ch];
                $i++;
                continue;
            }

            if (ctype_digit($ch)) {
                $start = $i;
                while ($i < $len && (ctype_digit($expr[$i]) || $expr[$i] === '.')) {
                    $i++;
                }
                $tokens[] = ['type' => 'number', 'value' => substr($expr, $start, $i - $start)];
                continue;
            }

            if (preg_match('/^[A-Za-z_][A-Za-z0-9_]*/', substr($expr, $i), $m) === 1) {
                $word = $m[0];
                $i += strlen($word);
                // Skip the function call rules_matching(GLOB) (not supported)
                if ($word === 'rules_matching') {
                    // skip up to the closing parenthesis
                    $depth = 0;
                    while ($i < $len) {
                        if ($expr[$i] === '(') {
                            $depth++;
                        } elseif ($expr[$i] === ')') {
                            $depth--;
                            if ($depth === 0) {
                                $i++;
                                break;
                            }
                        }
                        $i++;
                    }
                    $tokens[] = ['type' => 'number', 'value' => '0'];
                    continue;
                }
                if ($word === 'local_tests_only') {
                    $tokens[] = ['type' => 'number', 'value' => '1'];
                    continue;
                }
                $tokens[] = ['type' => 'rule', 'value' => $word];
                continue;
            }

            // Unknown character → invalid
            return null;
        }

        return $tokens;
    }

    /** Precedence as in Perl: the larger number binds more strongly. */
    private const PRECEDENCE = [
        '||' => 1, '&&' => 2, '==' => 3, '!=' => 3,
        '<' => 4, '>' => 4, '<=' => 4, '>=' => 4,
        '+' => 5, '-' => 5, '*' => 6, '/' => 6,
    ];

    /**
     * @param array<int, array{type:string, value:string}> $tokens
     * @param array<string, mixed> $values
     */
    private function parseBinary(array $tokens, int &$pos, array $values, int $minimum = 1): mixed
    {
        $left = $this->parseUnary($tokens, $pos, $values);
        while (isset($tokens[$pos]) && $tokens[$pos]['type'] === 'op') {
            $op = $tokens[$pos]['value'];
            $precedence = self::PRECEDENCE[$op] ?? 0;
            if ($precedence < $minimum) {
                break;
            }
            $pos++;
            $right = $this->parseBinary($tokens, $pos, $values, $precedence + 1);
            $left = match ($op) {
                '&&' => $left != 0 && $right != 0 ? 1 : 0,
                '||' => $left != 0 || $right != 0 ? 1 : 0,
                '+'  => (float) $left + (float) $right,
                '-'  => (float) $left - (float) $right,
                '*'  => (float) $left * (float) $right,
                '/'  => $right != 0 ? (float) $left / (float) $right : 0,
                '<'  => (int) ($left < $right),
                '>'  => (int) ($left > $right),
                '<=' => (int) ($left <= $right),
                '>=' => (int) ($left >= $right),
                '==' => (int) ($left == $right),
                '!=' => (int) ($left != $right),
            };
        }
        return $left;
    }

    /**
     * @param array<int, array{type:string, value:string}> $tokens
     * @param array<string, mixed> $values
     */
    private function parseUnary(array $tokens, int &$pos, array $values): mixed
    {
        if (!isset($tokens[$pos])) {
            return 0;
        }

        $token = $tokens[$pos];
        if ($token['type'] === 'op' && $token['value'] === '!') {
            $pos++;
            return (int) !$this->parseUnary($tokens, $pos, $values);
        }
        if ($token['type'] === 'op' && $token['value'] === '-') {
            $pos++;
            return -$this->parseUnary($tokens, $pos, $values);
        }
        if ($token['type'] === 'op' && $token['value'] === '(') {
            $pos++;
            $value = $this->parseBinary($tokens, $pos, $values);
            if (isset($tokens[$pos]) && $tokens[$pos]['value'] === ')') {
                $pos++;
            }
            return $value;
        }
        if ($token['type'] === 'number') {
            $pos++;
            return (float) $token['value'];
        }
        if ($token['type'] === 'rule') {
            $pos++;
            return $values[$token['value']] ?? 0;
        }

        $pos++;
        return 0;
    }
}
