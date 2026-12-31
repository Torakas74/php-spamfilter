<?php

declare(strict_types=1);

namespace App\Spam\SA;

/**
 * Lightweight HTML analysis for SpamAssassin HTML rules.
 *
 * Ports the essential metrics from Mail::SpamAssassin::HTML.
 * Deliberately without DOMDocument: HTML::Parser forgives broken markup,
 * DOMDocument normalises it too much and is more expensive.
 */
final class HtmlMetrics
{
    /** @var array<string,bool> valid HTML elements */
    private const ELEMENTS = [
        'a' => true, 'abbr' => true, 'acronym' => true, 'address' => true, 'area' => true,
        'b' => true, 'base' => true, 'bdo' => true, 'big' => true, 'blockquote' => true,
        'body' => true, 'br' => true, 'button' => true, 'caption' => true, 'cite' => true,
        'code' => true, 'col' => true, 'colgroup' => true, 'dd' => true, 'del' => true,
        'dfn' => true, 'div' => true, 'dl' => true, 'dt' => true, 'em' => true,
        'fieldset' => true, 'form' => true, 'h1' => true, 'h2' => true, 'h3' => true,
        'h4' => true, 'h5' => true, 'h6' => true, 'head' => true, 'hr' => true,
        'html' => true, 'i' => true, 'img' => true, 'input' => true, 'ins' => true,
        'kbd' => true, 'label' => true, 'legend' => true, 'li' => true, 'link' => true,
        'map' => true, 'meta' => true, 'noscript' => true, 'object' => true, 'ol' => true,
        'optgroup' => true, 'option' => true, 'p' => true, 'param' => true, 'pre' => true,
        'q' => true, 'samp' => true, 'script' => true, 'select' => true, 'small' => true,
        'span' => true, 'strong' => true, 'style' => true, 'sub' => true, 'sup' => true,
        'table' => true, 'tbody' => true, 'td' => true, 'textarea' => true, 'tfoot' => true,
        'th' => true, 'thead' => true, 'title' => true, 'tr' => true, 'tt' => true,
        'ul' => true, 'var' => true,
        // loose (not standard compliant, but accepted by SA)
        'applet' => true, 'basefont' => true, 'center' => true, 'dir' => true, 'font' => true,
        'frame' => true, 'frameset' => true, 'iframe' => true, 'isindex' => true, 'menu' => true,
        'noframes' => true, 's' => true, 'strike' => true, 'u' => true, 'nobr' => true,
        'x-sigsep' => true, 'x-tab' => true,
    ];

    /** @var array<string,bool> tricks: are rendered but do not count as a real element */
    private const TRICKS = [
        'bgsound' => true, 'embed' => true, 'listing' => true, 'plaintext' => true, 'xmp' => true,
    ];

    /** @var array<string,bool> */
    private const ELEMENTS_TEXT_STYLE = [
        'body' => true, 'font' => true, 'table' => true, 'tr' => true, 'th' => true, 'td' => true,
        'big' => true, 'small' => true, 'marquee' => true, 'span' => true, 'p' => true, 'div' => true,
        'a' => true, 'strong' => true, 'em' => true, 'b' => true, 'i' => true, 'sup' => true,
        'sub' => true,
    ];

    /** @var array<string,bool> */
    private const ELEMENTS_WHITESPACE = [
        'br' => true, 'div' => true, 'li' => true, 'th' => true, 'td' => true, 'dt' => true,
        'dd' => true, 'p' => true, 'hr' => true, 'blockquote' => true, 'pre' => true,
        'embed' => true, 'listing' => true, 'plaintext' => true, 'xmp' => true, 'title' => true,
        'h1' => true, 'h2' => true, 'h3' => true, 'h4' => true, 'h5' => true, 'h6' => true,
        'tr' => true,
    ];

    /** @var array<string,bool> */
    private const ELEMENTS_URI = [
        'body' => true, 'table' => true, 'tr' => true, 'td' => true, 'a' => true, 'area' => true,
        'link' => true, 'img' => true, 'frame' => true, 'iframe' => true, 'embed' => true,
        'script' => true, 'form' => true, 'base' => true, 'bgsound' => true, 'meta' => true,
    ];

    /** @var array<string,array<string,bool>> permitted attributes per tag */
    private const OK_ATTRIBUTES = [
        'body' => ['text' => true, 'bgcolor' => true, 'link' => true, 'alink' => true, 'vlink' => true, 'background' => true, 'style' => true],
        'font' => ['color' => true, 'face' => true, 'size' => true, 'style' => true],
        'marquee' => ['bgcolor' => true, 'background' => true, 'style' => true],
        'table' => ['bgcolor' => true, 'style' => true],
        'td' => ['bgcolor' => true, 'style' => true],
        'th' => ['bgcolor' => true, 'style' => true],
        'tr' => ['bgcolor' => true, 'style' => true],
        'span' => ['style' => true],
        'p' => ['style' => true],
        'div' => ['style' => true],
        'a' => ['style' => true],
        'strong' => ['style' => true],
        'em' => ['style' => true],
        'b' => ['style' => true],
        'i' => ['style' => true],
        'big' => ['style' => true],
        'small' => ['style' => true],
        'sup' => ['style' => true],
        'sub' => ['style' => true],
    ];

    /** @var array<int,float> */
    private const FONT_SIZE_MAP = [1 => 10.0, 2 => 13.0, 3 => 16.0, 4 => 18.0, 5 => 24.0, 6 => 32.0, 7 => 48.0];

    /** @var array<string,float> */
    private const FONT_KEYWORD_MAP = [
        'xx-small' => 9.0, 'x-small' => 10.0, 'small' => 13.0, 'medium' => 16.0,
        'large' => 18.0, 'x-large' => 24.0, 'xx-large' => 32.0,
    ];

    /** @var array<string,array{0:int,1:int,2:int}> */
    private const NAMED_COLORS = [
        'aqua' => [0, 255, 255], 'black' => [0, 0, 0], 'blue' => [0, 0, 255],
        'fuchsia' => [255, 0, 255], 'gray' => [128, 128, 128], 'green' => [0, 128, 0],
        'lime' => [0, 255, 0], 'maroon' => [128, 0, 0], 'navy' => [0, 0, 128],
        'olive' => [128, 128, 0], 'purple' => [128, 0, 128], 'red' => [255, 0, 0],
        'silver' => [192, 192, 192], 'teal' => [0, 128, 128], 'white' => [255, 255, 255],
        'yellow' => [255, 255, 0], 'orange' => [255, 165, 0], 'transparent' => [0, 0, 0],
    ];

    /**
     * Analyses an HTML document.
     *
     * @return array<string,mixed>
     */
    public static function analyze(string $html): array
    {
        $state = self::initialState();
        $state['length'] = strlen($html);
        $state['results']['html'] = 1;

        $len = strlen($html);
        $pos = 0;
        $textBuf = '';

        while ($pos < $len) {
            $lt = strpos($html, '<', $pos);
            if ($lt === false) {
                $textBuf .= substr($html, $pos);
                break;
            }
            if ($lt > $pos) {
                $textBuf .= substr($html, $pos, $lt - $pos);
            }

            // Comment
            if (substr($html, $lt, 4) === '<!--') {
                self::flushText($state, $textBuf);
                $textBuf = '';
                $end = strpos($html, '-->', $lt + 4);
                if ($end === false) {
                    $comment = substr($html, $lt);
                    $pos = $len;
                } else {
                    $comment = substr($html, $lt, $end + 3 - $lt);
                    $pos = $end + 3;
                }
                $state['results']['comment'][] = $comment;
                continue;
            }

            // Declaration / DOCTYPE / CDATA / PI
            if ($lt + 1 < $len && ($html[$lt + 1] === '!' || $html[$lt + 1] === '?')) {
                self::flushText($state, $textBuf);
                $textBuf = '';
                if (substr($html, $lt, 9) === '<![CDATA[') {
                    $end = strpos($html, ']]>', $lt + 9);
                    $pos = $end === false ? $len : $end + 3;
                    continue;
                }
                $gt = strpos($html, '>', $lt + 2);
                if ($gt === false) {
                    $pos = $len;
                    continue;
                }
                $decl = substr($html, $lt, $gt - $lt + 1);
                if (preg_match('/^<!doctype/i', $decl) === 1) {
                    $state['elements']++;
                    $state['tags']++;
                    $state['inside']['!doctype'] = 0;
                }
                $pos = $gt + 1;
                continue;
            }

            // Tag
            $gt = strpos($html, '>', $lt + 1);
            if ($gt === false) {
                $textBuf .= substr($html, $lt);
                break;
            }
            $rawTag = substr($html, $lt, $gt - $lt + 1);
            // Obviously not a tag (e.g. "a < b"): treat as text
            if (preg_match('/^<\/?[A-Za-z][A-Za-z0-9:_-]*(?:\s[^>]*)?\/?>$/s', $rawTag) !== 1) {
                $textBuf .= '<';
                $pos = $lt + 1;
                continue;
            }
            self::flushText($state, $textBuf);
            $textBuf = '';
            self::handleTag($state, $rawTag);
            $pos = $gt + 1;
        }

        self::flushText($state, $textBuf);

        // Final metrics as in HTML.pm::html_end
        $results = $state['results'];
        $tags = $state['tags'];
        $results['length'] = $state['length'];
        $results['image_area'] = $state['image_area'];
        $results['min_size'] = $state['min_size'];
        $results['max_size'] = $state['max_size'];
        $results['closed_extra_ratio'] = $tags > 0 ? $state['closed_extra'] / $tags : 0.0;
        $results['bad_tag_ratio'] = $tags > 0 ? ($tags - $state['elements']) / $tags : 0.0;
        $results['non_element_ratio'] = $state['tags_seen'] > 0
            ? ($state['tags_seen'] - $state['elements_seen']) / $state['tags_seen']
            : 0.0;
        $results['obfuscation_ratio'] = $tags > 0 ? $state['obfuscation'] / $tags : 0.0;
        $results['inside'] = $state['inside'];
        $results['comment'] = $state['results']['comment'] ?? [];
        $results['title'] = $state['results']['title'] ?? [];
        $results['anchor'] = $state['results']['anchor'] ?? [];
        $results['uri_detail'] = $state['uri_detail'];

        // Produce the rendered text (as HTML.pm::get_rendered_text)
        $rendered = implode('', $state['text']);
        $rendered = (string) preg_replace('/^[ \x00]+/', '', $rendered);
        $rendered = (string) preg_replace('/[ \x00]+$/', '', $rendered);
        $rendered = (string) preg_replace('/ +/', ' ', $rendered);
        $rendered = (string) preg_replace('/ ?(?:\x00 ?)+/', "\n\n", $rendered);
        $rendered = str_replace("\xc2\xa0", ' ', $rendered);
        $rendered = (string) preg_replace('/ ?\n ?/', "\n", $rendered);
        $rendered = trim($rendered, ' ');

        $results['rendered_text'] = $rendered;
        $results['html_length'] = strlen($rendered);
        $nonSpace = preg_replace('/\s+/', '', $rendered);
        $results['non_space_len'] = strlen($nonSpace ?? '');
        $results['text_len'] = $state['length'];
        $results['ratio'] = $state['length'] > 0
            ? ($state['length'] - $results['html_length']) / $state['length']
            : 0.0;

        return $results;
    }

    /**
     * @return array<string,mixed>
     */
    private static function initialState(): array
    {
        $defaultStyle = [
            'tag' => 'default',
            'fgcolor' => [0, 0, 0],
            'bgcolor' => [255, 255, 255],
            'font_size' => 16.0,
            'style_display' => null,
            'style_visibility' => null,
            'style_position' => null,
            'style_left' => null,
            'style_top' => null,
            'transform_hidden' => false,
        ];
        return [
            'results' => [],
            'inside' => [],
            'tags' => 0,
            'tags_seen' => 0,
            'elements' => 0,
            'elements_seen' => 0,
            'closed_extra' => 0,
            'obfuscation' => 0,
            'backhair' => [],
            'image_area' => 0.0,
            'min_size' => 16.0,
            'max_size' => 16.0,
            'length' => 0,
            'text' => [],
            'text_invisible' => [],
            'br' => null,
            'text_style' => [$defaultStyle],
            'text_style_count' => ['default' => 1],
            'anchor_refs' => 0,
            'anchor_uri' => '',
            'title_index' => -1,
            'script_type' => 'text/javascript',
            'charsets' => '',
            'uri_detail' => [],
            'base_href' => '',
            'closed_body' => false,
            'in_style_tag' => false,
            'blocks' => [],
            'unsupported_block' => null,
        ];
    }

    /**
     * @param array<string,mixed> $state
     */
    private static function flushText(array &$state, string $text): void
    {
        if ($text === '') {
            return;
        }
        self::handleText($state, $text);
    }

    /**
     * @param array<string,mixed> $state
     */
    private static function handleTag(array &$state, string $rawTag): void
    {
        $closing = str_starts_with($rawTag, '</');
        $selfClosing = str_ends_with(rtrim($rawTag), '/>');

        $inner = substr($rawTag, $closing ? 2 : 1);
        if ($closing) {
            $tag = strtolower(trim($inner, " \t\r\n/>"));
            $attr = [];
        } else {
            if (preg_match('/^([A-Za-z][A-Za-z0-9:_-]*)(.*)$/s', $inner, $m) !== 1) {
                return;
            }
            $tag = strtolower($m[1]);
            $attrRaw = $m[2];
            $selfClosing = str_ends_with(rtrim($attrRaw), '/');
            $attrRaw = rtrim($attrRaw);
            if (str_ends_with($attrRaw, '/')) {
                $attrRaw = substr($attrRaw, 0, -1);
            }
            $attr = self::parseAttributes($attrRaw);
        }

        $maybeNamespace = preg_match('/^(?:o|st\d):[\w-]+\/?$/', $tag) === 1;
        $isElement = isset(self::ELEMENTS[$tag]) || $maybeNamespace;
        $isTrick = isset(self::TRICKS[$tag]);

        if ($isElement) {
            $state['elements']++;
            if (!array_key_exists($tag, $state['inside'])) {
                $state['elements_seen']++;
            }
        }
        $state['tags']++;
        if (!array_key_exists($tag, $state['inside'])) {
            $state['tags_seen']++;
        }

        $num = $closing ? -1 : 1;
        if (!isset($state['inside'][$tag])) {
            $state['inside'][$tag] = 0;
        }
        $state['inside'][$tag] += $num;
        if ($state['inside'][$tag] < 0) {
            $state['inside'][$tag] = 0;
            $state['closed_extra']++;
        }

        if ($maybeNamespace) {
            return;
        }
        if (!$isElement && !$isTrick) {
            return;
        }

        if (isset(self::ELEMENTS_TEXT_STYLE[$tag])) {
            self::textStyle($state, $tag, $attr, $num);
        }
        if (isset(self::ELEMENTS_WHITESPACE[$tag])) {
            self::whitespace($state, $tag);
        }

        if (!$closing) {
            if (isset(self::ELEMENTS_URI[$tag])) {
                self::htmlUri($state, $tag, $attr);
            }
            self::htmlTests($state, $tag, $attr);
            if ($tag === 'script') {
                $type = strtolower(trim((string) ($attr['type'] ?? '')));
                $state['script_type'] = ($type === '' || $type === 'module') ? 'text/javascript' : $type;
                $state['in_style_tag'] = false;
            }
            if ($tag === 'style') {
                $state['in_style_tag'] = true;
            }
        } else {
            if ($tag === 'a' && $state['anchor_refs'] > 0) {
                $state['anchor_refs']--;
            }
            if ($tag === 'body') {
                $state['closed_body'] = true;
            }
            if ($tag === 'script') {
                $state['in_style_tag'] = false;
            }
            if ($tag === 'style') {
                $state['in_style_tag'] = false;
            }
            if (isset(self::ELEMENTS_WHITESPACE[$tag]) && $state['br'] !== null) {
                $state['text'][$state['br']] = "\xc2\xa0";
                $state['br'] = null;
            }
        }
    }

    /**
     * @param array<string,mixed> $state
     * @return array<string,string>
     */
    private static function parseAttributes(string $raw): array
    {
        $attrs = [];
        $len = strlen($raw);
        $i = 0;
        while ($i < $len) {
            while ($i < $len && ctype_space($raw[$i])) {
                $i++;
            }
            if ($i >= $len) {
                break;
            }
            $nameStart = $i;
            while ($i < $len && !ctype_space($raw[$i]) && $raw[$i] !== '=' && $raw[$i] !== '/') {
                $i++;
            }
            $name = strtolower(substr($raw, $nameStart, $i - $nameStart));
            if ($name === '') {
                $i++;
                continue;
            }
            while ($i < $len && ctype_space($raw[$i])) {
                $i++;
            }
            $value = '';
            if ($i < $len && $raw[$i] === '=') {
                $i++;
                while ($i < $len && ctype_space($raw[$i])) {
                    $i++;
                }
                if ($i < $len && ($raw[$i] === '"' || $raw[$i] === "'")) {
                    $quote = $raw[$i];
                    $i++;
                    $valStart = $i;
                    $endQuote = strpos($raw, $quote, $i);
                    if ($endQuote === false) {
                        $value = substr($raw, $valStart);
                        $i = $len;
                    } else {
                        $value = substr($raw, $valStart, $endQuote - $valStart);
                        $i = $endQuote + 1;
                    }
                } else {
                    $valStart = $i;
                    while ($i < $len && !ctype_space($raw[$i]) && $raw[$i] !== '>') {
                        $i++;
                    }
                    $value = substr($raw, $valStart, $i - $valStart);
                }
            }
            $attrs[$name] = self::decodeEntities($value);
        }
        return $attrs;
    }

    /**
     * @param array<string,mixed> $state
     */
    private static function handleText(array &$state, string $text): void
    {
        $inside = $state['inside'];
        if (($inside['script'] ?? 0) > 0) {
            return;
        }
        if (($inside['style'] ?? 0) > 0 || $state['in_style_tag']) {
            return;
        }

        if (($inside['a'] ?? 0) > 0 && $state['anchor_refs'] > 0) {
            // Anchor text belongs to the <a> opened last; SA uses an anchor array.
            $last = count($state['results']['anchor'] ?? []) - 1;
            if ($last >= 0) {
                $state['results']['anchor'][$last] .= $text;
            }
            $uri = $state['anchor_uri'];
            if ($uri !== '') {
                $n = count($state['uri_detail'][$uri]['anchor_text']) - 1;
                $state['uri_detail'][$uri]['anchor_text'][$n] .= $text;
            }
        }
        if (($inside['title'] ?? 0) > 0 && $state['title_index'] >= 0) {
            if (!isset($state['results']['title'][$state['title_index']])) {
                $state['results']['title'][$state['title_index']] = '';
            }
            $state['results']['title'][$state['title_index']] .= $text;
        }

        $invisibleForBayes = false;
        if (preg_match('/[^ \t\n\r\f\x0b]|\xc2\xa0/', str_replace("\xc2\xa0", '', $text)) === 1) {
            $invisibleForBayes = self::fontInvisible($state);
        }

        // Obfuscation detection: word split by a tag
        $prev = $state['text'][count($state['text']) - 1] ?? null;
        if ($prev !== null && $prev !== '') {
            if (preg_match('/^[^\s\x00\xa0\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]/s', $text) === 1
                && preg_match('/[^\s\x00\xa0\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]\z/s', $prev) === 1) {
                $state['obfuscation']++;
            }
        }

        if ($invisibleForBayes) {
            $state['text'][] = preg_replace('/[ \t\n\r\f\x0b]+/', ' ', $text) ?? $text;
            $state['text_invisible'][] = true;
        } else {
            $normalized = preg_replace('/[ \t\n\r\f\x0b]+/', ' ', $text) ?? $text;
            if ($normalized !== ' ') {
                $state['br'] = null;
            }
            $state['text'][] = $normalized;
            $state['text_invisible'][] = false;
        }
    }

    /**
     * @param array<string,mixed> $state
     */
    private static function whitespace(array &$state, string $tag): void
    {
        if ($tag === 'br') {
            $state['text'][] = "\n";
            $state['text_invisible'][] = false;
            $state['br'] = count($state['text']) - 1;
        } elseif (preg_match('/^(?:li|t[hd]|d[td]|embed|h\d)$/', $tag) === 1) {
            $state['text'][] = ' ';
            $state['text_invisible'][] = false;
        } elseif (preg_match('/^(?:div|p|hr|blockquote|pre|listing|plaintext|xmp|title|tr)$/', $tag) === 1) {
            $state['text'][] = "\x00";
            $state['text_invisible'][] = false;
        }
    }

    /**
     * @param array<string,mixed> $state
     * @param array<string,string> $attr
     */
    private static function textStyle(array &$state, string $tag, array $attr, int $num): void
    {
        if ($tag === 'th') {
            $tag = 'td';
        }
        $counts = &$state['text_style_count'];
        $stack = &$state['text_style'];

        if ($num === 1) {
            if ($tag === 'td' || $tag === 'tr') {
                self::closeTableTag($state, $tag);
            }
            $new = $stack[count($stack) - 1] ?? self::defaultStyle();
            $new['tag'] = $tag;

            if ($tag === 'big') {
                $new['font_size'] *= 1.2;
            }
            if ($tag === 'small') {
                $new['font_size'] /= 1.2;
            }

            $ok = self::OK_ATTRIBUTES[$tag] ?? [];
            $names = array_keys($attr);
            usort($names, static function (string $a, string $b): int {
                if ($a === 'style' && $b !== 'style') {
                    return 1;
                }
                if ($b === 'style' && $a !== 'style') {
                    return -1;
                }
                return strcmp($a, $b);
            });

            foreach ($names as $name) {
                if (!isset($ok[$name])) {
                    continue;
                }
                $value = $attr[$name];
                if ($name === 'text' || $name === 'color') {
                    $c = self::parseColor($value);
                    if ($c === null) {
                        $state['results']['font_invalid_color'] = 1;
                    } else {
                        $new['fgcolor'] = $c;
                    }
                } elseif ($name === 'bgcolor') {
                    $c = self::parseColor($value);
                    if ($c === null) {
                        $state['results']['font_invalid_color'] = 1;
                    } else {
                        $new['bgcolor'] = $c;
                    }
                } elseif ($name === 'size') {
                    $size = null;
                    if (preg_match('/^\s*([+-]\d+)/', $value, $m) === 1) {
                        $size = 3 + (int) $m[1];
                    } elseif (preg_match('/^\s*(\d+)/', $value, $m) === 1) {
                        $size = (int) $m[1];
                    }
                    if ($size !== null) {
                        if ($size < 1) {
                            $size = 1;
                            $state['results']['font_invalid_size'] = 1;
                        } elseif ($size > 7) {
                            $size = 7;
                            $state['results']['font_invalid_size'] = 1;
                        }
                        $new['font_size'] = self::FONT_SIZE_MAP[$size] ?? 16.0;
                    } else {
                        $state['results']['font_invalid_size'] = 1;
                    }
                } elseif ($name === 'style') {
                    self::parseStyle($state, $new, $value, $stack);
                } else {
                    $new[$name] = $value;
                }

                self::blendColors($new, $stack[count($stack) - 1] ?? null);
                if ($new['font_size'] > $state['max_size']) {
                    $state['max_size'] = $new['font_size'];
                } elseif ($new['font_size'] < $state['min_size']) {
                    $state['min_size'] = $new['font_size'];
                }
            }

            $stack[] = $new;
            $counts[$new['tag']] = ($counts[$new['tag']] ?? 0) + 1;
        } else {
            if ($tag !== 'body') {
                self::closeTag($state, $tag);
            }
        }
    }

    /**
     * @param array<string,mixed> $state
     * @param array<string,mixed> $new
     * @param array<int,array<string,mixed>> $stack
     */
    private static function parseStyle(array &$state, array &$new, string $style, array $stack): void
    {
        // $new already contains the inherited parent values and the HTML attributes.
        // CSS only overrides the properties it actually sets.
        $parent = $stack[count($stack) - 1] ?? self::defaultStyle();
        $new['style'] = $style;
        $parts = explode(';', $style);
        foreach ($parts as $part) {
            $part = preg_replace('/\s+/', ' ', $part) ?? $part;
            $part = preg_replace('/(?<!\s)\s*+!\s*+important$/i', '', $part) ?? $part;

            if (preg_match('/^\s*(background-)?color:\s*(.+?)\s*$/i', $part, $m) === 1) {
                $which = $m[1] !== '' ? 'bgcolor' : 'fgcolor';
                $value = strtolower($m[2]);
                if ($value === 'currentcolor') {
                    if ($which === 'bgcolor') {
                        $new['bgcolor'] = null;
                    } else {
                        $new['fgcolor'] = $parent['fgcolor'] ?? [0, 0, 0];
                    }
                } elseif ($value !== 'inherit') {
                    $c = self::parseColor($value);
                    if ($c === null) {
                        $state['results']['font_invalid_color'] = 1;
                    } else {
                        $new[$which] = $c;
                    }
                }
            } elseif (preg_match('/^\s*background:\s*(.+?)\s*$/i', $part, $m) === 1) {
                $layers = self::parseCssBackground($m[1]);
                if ($layers === [] || count($layers[count($layers) - 1]) > 20) {
                    continue;
                }
                foreach ($layers[count($layers) - 1] as $value) {
                    if (strtolower($value) === 'currentcolor') {
                        $new['bgcolor'] = null;
                        break;
                    }
                    $c = self::parseColor($value);
                    if ($c !== null) {
                        $new['bgcolor'] = $c;
                        break;
                    }
                }
            } elseif (preg_match('/^\s*font-size:\s*(.+?)\s*$/i', $part, $m) === 1) {
                $size = self::parseFontSize($m[1], $parent['font_size'] ?? 16.0);
                if ($size === null) {
                    $state['results']['font_invalid_size'] = 1;
                } else {
                    $new['font_size'] = $size;
                }
            } elseif (preg_match('/^\s*(display|visibility|position|left|top|transform)\s*:\s*(\S.*?)\s*$/i', $part, $m) === 1) {
                $prop = strtolower($m[1]);
                $val = strtolower($m[2]);
                if ($prop === 'transform') {
                    $new['transform_hidden'] = self::cssTransformHidden($val);
                } elseif ($prop === 'display' || $prop === 'visibility' || $prop === 'position') {
                    $new['style_' . $prop] = $val;
                } else {
                    $new['style_' . $prop] = $val;
                }
            }
        }
        if (($new['bgcolor'] ?? null) === null && ($new['fgcolor'] ?? null) !== null) {
            $new['bgcolor'] = $new['fgcolor'];
        }
    }

    /**
     * @param array<string,mixed> $new
     * @param array<string,mixed>|null $parent
     */
    private static function blendColors(array &$new, ?array $parent): void
    {
        if ($parent !== null && isset($new['bgcolor']) && isset($parent['bgcolor'])) {
            $new['bgcolor'] = self::blend($new['bgcolor'], $parent['bgcolor']);
        }
        if (isset($new['fgcolor']) && isset($new['bgcolor'])) {
            $new['fgcolor'] = self::blend($new['fgcolor'], $new['bgcolor']);
        }
    }

    /**
     * @param array{0:int,1:int,2:int,3?:float} $fg
     * @param array{0:int,1:int,2:int,3?:float} $bg
     * @return array{0:int,1:int,2:int}
     */
    private static function blend(array $fg, array $bg): array
    {
        $a = $fg[3] ?? 1.0;
        if ($a >= 1.0) {
            return [$fg[0], $fg[1], $fg[2]];
        }
        return [
            (int) round($fg[0] * $a + $bg[0] * (1 - $a)),
            (int) round($fg[1] * $a + $bg[1] * (1 - $a)),
            (int) round($fg[2] * $a + $bg[2] * (1 - $a)),
        ];
    }

    /**
     * @param array<string,mixed> $state
     */
    private static function closeTableTag(array &$state, string $tag): void
    {
        $counts = $state['text_style_count'];
        $stack = &$state['text_style'];
        if (($counts[$tag] ?? 0) <= 0) {
            return;
        }
        while ($stack !== []) {
            $top = $stack[count($stack) - 1]['tag'];
            if (($tag === 'td' && ($top === 'font' || $top === 'td'))
                || ($tag === 'tr' && preg_match('/^(?:font|td|tr)$/', $top) === 1)) {
                $style = array_pop($stack);
                if ($style !== null) {
                    $state['text_style_count'][$style['tag']]--;
                }
            } else {
                break;
            }
        }
    }

    /**
     * @param array<string,mixed> $state
     */
    private static function closeTag(array &$state, string $tag): void
    {
        if (($state['text_style_count'][$tag] ?? 0) <= 0) {
            return;
        }
        while ($state['text_style'] !== []) {
            $current = array_pop($state['text_style']);
            if ($current !== null) {
                $state['text_style_count'][$current['tag']]--;
                if ($current['tag'] === $tag) {
                    break;
                }
            }
        }
    }

    /**
     * @param array<string,mixed> $state
     */
    private static function fontInvisible(array &$state): bool
    {
        $style = $state['text_style'][count($state['text_style']) - 1] ?? null;
        if ($style === null) {
            return false;
        }
        if (($style['font_size'] ?? 16.0) < 8) {
            return true;
        }
        if (($style['style_display'] ?? null) === 'none') {
            return true;
        }
        if (($style['style_visibility'] ?? null) === 'hidden') {
            return true;
        }
        if (!empty($style['transform_hidden'])) {
            return true;
        }
        $position = $style['style_position'] ?? null;
        if ($position !== null && preg_match('/^(?:absolute|fixed)\b/i', $position) === 1) {
            foreach (['style_left', 'style_top'] as $prop) {
                $val = $style[$prop] ?? null;
                if ($val !== null && preg_match('/^\s*(-\d+(?:\.\d+)?)\s*(?:px|pt|em|rem|ex|%)?\s*$/', $val, $m) === 1) {
                    if ((float) $m[1] <= -1000) {
                        return true;
                    }
                }
            }
        }
        $dist = self::colorDistance($style['fgcolor'] ?? [0, 0, 0], $style['bgcolor'] ?? [255, 255, 255]);
        if ($dist < 12) {
            $state['results']['font_low_contrast'] = 1;
            return true;
        }
        return false;
    }

    /**
     * @param array{0:int,1:int,2:int} $a
     * @param array{0:int,1:int,2:int} $b
     */
    private static function colorDistance(array $a, array $b): float
    {
        $r = $a[0] - $b[0];
        $g = $a[1] - $b[1];
        $bl = $a[2] - $b[2];
        return sqrt((0.2126 * $r) ** 2 + (0.7152 * $g) ** 2 + (0.0722 * $bl) ** 2);
    }

    /**
     * @param array<string,mixed> $state
     * @param array<string,string> $attr
     */
    private static function htmlTests(array &$state, string $tag, array $attr): void
    {
        if ($tag === 'font' && isset($attr['face'])) {
            if (preg_match('/^\s*+(?:["\'.]?[a-z ]|(?<= ))[a-z -]*[a-z]\d?["\']?(?:,\s*["\']?[a-z][a-z -]*[a-z]\d?["\']?)*;?$/i', $attr['face']) === 1) {
                // okay
            } else {
                $state['results']['font_face_bad'] = 1;
            }
        }

        if ($tag === 'img' && ($state['inside']['a'] ?? 0) > 0) {
            $state['results']['anchor'][] = "<img>\n";
        }

        if ($tag === 'img' && isset($attr['width'], $attr['height'])) {
            $width = 0;
            $height = 0;
            if (preg_match('/^(\d+)(\%)?$/', $attr['width'], $m) === 1) {
                $width = (int) $m[1];
                if (($m[2] ?? '') === '%') {
                    $width *= 8;
                }
            }
            if (preg_match('/^(\d+)(\%)?$/', $attr['height'], $m) === 1) {
                $height = (int) $m[1];
                if (($m[2] ?? '') === '%') {
                    $height *= 6;
                }
            }
            if ($width <= 0) {
                $width = 200;
            }
            if ($height <= 0) {
                $height = 200;
            }
            $state['image_area'] += $width * $height;
        }

        if ($tag === 'form' && isset($attr['action']) && preg_match('/mailto:/i', $attr['action']) === 1) {
            $state['results']['form_action_mailto'] = 1;
        }
        if ($tag === 'object' || $tag === 'embed') {
            $state['results']['embeds'] = 1;
        }

        if ($tag === 'a') {
            $uri = isset($attr['href']) ? self::canonUri($attr['href']) : '';
            if ($uri !== '' && preg_match('/^(?:data|mailto|file|cid|tel):/i', $uri) !== 1) {
                $uri = self::targetUri($state['base_href'] ?? '', $uri);
            }
            $state['anchor_uri'] = $uri;
            if ($uri !== '') {
                $state['uri_detail'][$uri]['anchor_text'][] = '';
            }
            $state['results']['anchor'][] = '';
            if ($state['anchor_refs'] < 10) {
                $state['anchor_refs']++;
            }
            if (isset($attr['data-saferedirecturl'])) {
                self::pushUri($state, 'a', $attr['data-saferedirecturl']);
            }
        }
        if ($tag === 'title') {
            $state['title_index']++;
            $state['results']['title'][$state['title_index']] = '';
        }
        if ($tag === 'meta' && isset($attr['http-equiv'], $attr['content'])
            && preg_match('/Content-Type/i', $attr['http-equiv']) === 1
            && preg_match('/\bcharset\s*=\s*["\']?([^"\']+)/i', $attr['content'], $m) === 1) {
            $state['charsets'] .= ($state['charsets'] !== '' ? ' ' : '') . $m[1];
        }
    }

    /**
     * @param array<string,mixed> $state
     * @param array<string,string> $attr
     */
    private static function htmlUri(array &$state, string $tag, array $attr): void
    {
        if (preg_match('/^(?:body|table|tr|td)$/', $tag) === 1) {
            if (isset($attr['background'])) {
                self::pushUri($state, $tag, $attr['background']);
            }
        } elseif (preg_match('/^(?:a|area|link)$/', $tag) === 1) {
            $href = $attr['href'] ?? null;
            if ($href === null) {
                foreach ($attr as $k => $v) {
                    if (preg_match('/\w{1,8}\/href/', $k) === 1) {
                        $href = $v;
                        break;
                    }
                }
            }
            if ($href !== null) {
                $href = str_replace("\xEF\xBB\xBF", '', $href);
                self::pushUri($state, $tag, $href);
            }
            if (isset($attr['data-saferedirecturl'])) {
                self::pushUri($state, $tag, $attr['data-saferedirecturl']);
            }
        } elseif (preg_match('/^(?:img|frame|iframe|embed|script|bgsound)$/', $tag) === 1) {
            $src = $attr['src'] ?? null;
            if ($src === null) {
                foreach ($attr as $k => $v) {
                    if (preg_match('/\w{1,8}\/src/', $k) === 1) {
                        $src = $v;
                        break;
                    }
                }
            }
            if ($src !== null) {
                self::pushUri($state, $tag, $src);
            }
        } elseif ($tag === 'form') {
            if (isset($attr['action'])) {
                self::pushUri($state, 'form', $attr['action']);
            }
        } elseif ($tag === 'base') {
            if (isset($attr['href']) && $attr['href'] !== '') {
                $uri = self::canonUri($attr['href']);
                self::pushUri($state, 'base', $uri);
                if (preg_match('@^(?:https?|ftp):/{0,2}@i', $uri) === 1) {
                    $uri = (string) preg_replace('@^([a-z]+:/{0,2}[^/]+/.*?)[^/\.]+\.[^/\.]{2,4}$@i', '$1', $uri);
                    if (!str_ends_with($uri, '/')) {
                        $uri .= '/';
                    }
                    $state['base_href'] = $uri;
                }
            }
        } elseif ($tag === 'meta' && isset($attr['http-equiv'], $attr['content'])
            && preg_match('/refresh/i', $attr['http-equiv']) === 1
            && preg_match('/\burl\s*=/i', $attr['content']) === 1) {
            $uri = (string) preg_replace('/^.*\burl\s*=\s*/i', '', $attr['content']);
            $uri = (string) preg_replace('/\s*(?:;.*)$/i', '', $uri);
            self::pushUri($state, 'meta', $uri);
        }
    }

    /**
     * @param array<string,mixed> $state
     */
    private static function pushUri(array &$state, string $type, string $uri): void
    {
        $uri = self::canonUri($uri);
        if ($uri === '') {
            return;
        }
        $target = $uri;
        if (preg_match('/^(?:data|mailto|file|cid|tel):/i', $uri) !== 1) {
            $target = self::targetUri($state['base_href'] ?? '', $uri);
            if ($target === '') {
                return;
            }
        }
        $state['uri_detail'][$target]['types'][$type] = true;
    }

    private static function canonUri(string $uri): string
    {
        $uri = trim($uri, " \t\r\n\xA0");
        if (preg_match('/^(?:https?|ftp):/i', $uri) === 1) {
            $uri = preg_replace('/[\s\xA0]+/', '', $uri) ?? $uri;
        }
        if (strlen($uri) > 1024) {
            $uri = substr($uri, 0, 1024);
        }
        return $uri;
    }

    private static function targetUri(string $base, string $r): string
    {
        $parts = parse_url($r);
        if ($parts === false) {
            return $r;
        }
        if (!isset($parts['scheme']) && isset($parts['host'])) {
            $scheme = strtolower((string) (parse_url($base, PHP_URL_SCHEME) ?: ''));
            $host = strtolower((string) $parts['host']);
            if (str_starts_with($host, 'www')) {
                $parts['scheme'] = 'http';
            } elseif (str_starts_with($host, 'ftp')) {
                $parts['scheme'] = 'ftp';
            }
        }
        if (!isset($parts['scheme']) && $base !== '') {
            $baseParts = parse_url($base);
            if (is_array($baseParts)) {
                $parts['scheme'] = $baseParts['scheme'] ?? null;
                $parts['host'] = $baseParts['host'] ?? null;
                if (isset($baseParts['port'])) {
                    $parts['port'] = $baseParts['port'];
                }
                if (!str_starts_with($r, '/') && isset($baseParts['path'])) {
                    $dir = substr($baseParts['path'], 0, (int) strrpos($baseParts['path'], '/') + 1);
                    $parts['path'] = $dir . ($parts['path'] ?? '');
                }
            }
        }
        if (!isset($parts['scheme']) && !isset($parts['host'])) {
            return $r;
        }
        $out = '';
        if (isset($parts['scheme']) && $parts['scheme'] !== null && $parts['scheme'] !== '') {
            $out .= $parts['scheme'] . ':';
        }
        if (isset($parts['host']) && $parts['host'] !== null && $parts['host'] !== '') {
            $out .= '//' . $parts['host'];
            if (isset($parts['port'])) {
                $out .= ':' . $parts['port'];
            }
        }
        $out .= $parts['path'] ?? '';
        if (isset($parts['query'])) {
            $out .= '?' . $parts['query'];
        }
        if (isset($parts['fragment'])) {
            $out .= '#' . $parts['fragment'];
        }
        return $out;
    }

    /**
     * @return array{0:int,1:int,2:int,3:float}|null
     */
    private static function parseColor(string $color): ?array
    {
        $color = strtolower(trim($color));
        if ($color === 'transparent') {
            return [0, 0, 0, 0.0];
        }
        if (isset(self::NAMED_COLORS[$color])) {
            [$r, $g, $b] = self::NAMED_COLORS[$color];
            return [$r, $g, $b, 1.0];
        }
        if (preg_match('/^#([0-9a-f]{3}|[0-9a-f]{6})$/', $color, $m) === 1) {
            $hex = $m[1];
            if (strlen($hex) === 3) {
                $hex = $hex[0] . $hex[0] . $hex[1] . $hex[1] . $hex[2] . $hex[2];
            }
            return [(int) hexdec(substr($hex, 0, 2)), (int) hexdec(substr($hex, 2, 2)), (int) hexdec(substr($hex, 4, 2)), 1.0];
        }
        if (preg_match('/^rgba?\s*\((.*)\)$/', $color, $m) === 1) {
            $args = preg_split('/[ ,\/]+/', trim($m[1])) ?: [];
            if (count($args) === 3) {
                $args[] = '1';
            }
            if (count($args) !== 4) {
                return null;
            }
            foreach ($args as $arg) {
                if (preg_match('/^(?:none|[+-]?(?:\d*+\.)?\d++%?)$/', $arg) !== 1) {
                    return null;
                }
            }
            $rgb = [];
            for ($i = 0; $i < 3; $i++) {
                $v = $args[$i];
                if (str_ends_with($v, '%')) {
                    $rgb[] = (int) round((float) substr($v, 0, -1) * 255 / 100);
                } else {
                    $rgb[] = (int) round((float) $v);
                }
            }
            $a = $args[3];
            $alpha = str_ends_with($a, '%') ? (float) substr($a, 0, -1) / 100 : (float) $a;
            return [$rgb[0], $rgb[1], $rgb[2], $alpha];
        }
        return null;
    }

    private static function parseFontSize(string $size, float $parentSize): ?float
    {
        $size = strtolower(trim($size));
        if (preg_match('/^([\d.]+)\s*(px|pt|r?em|ex|%)?$/', $size, $m) === 1) {
            $value = (float) $m[1];
            $unit = $m[2] ?? 'px';
            return match ($unit) {
                'px' => $value,
                'pt' => $value * 1.33,
                'em' => $value * $parentSize,
                'rem' => $value * 16,
                'ex' => $value * 7,
                '%' => $value / 100 * $parentSize,
                default => null,
            };
        }
        if (isset(self::FONT_KEYWORD_MAP[$size])) {
            return self::FONT_KEYWORD_MAP[$size];
        }
        return match ($size) {
            'larger' => $parentSize * 1.2,
            'smaller' => $parentSize / 1.2,
            'inherit' => $parentSize,
            'initial' => 16.0,
            default => null,
        };
    }

    private static function cssTransformHidden(string $transform): bool
    {
        $last = strrpos($transform, ')');
        if ($last !== false) {
            $transform = substr($transform, 0, $last + 1);
        }
        if (preg_match('/\bscale[xy]?\(\s*0(?:\.0+)?(?:%|[a-z]+)?(?:[,\s][^)]*)?\)/i', $transform) === 1) {
            return true;
        }
        if (preg_match('/\bscale\([^,()]++,\s*0(?:\.0+)?(?:%|[a-z]+)?\s*\)/i', $transform) === 1) {
            return true;
        }
        return false;
    }

    /**
     * @return array<int,array<int,string>>
     */
    private static function parseCssBackground(string $background): array
    {
        $layers = [];
        $tokens = [];
        $token = '';
        $stack = [];
        $state = 0;
        $len = strlen($background);
        for ($i = 0; $i < $len; $i++) {
            $ch = $background[$i];
            if ($state === 0) {
                if ($ch === ' ') {
                    if ($token !== '') {
                        $tokens[] = $token;
                        $token = '';
                    }
                } elseif ($ch === '(') {
                    $token .= $ch;
                    $stack[] = $state;
                    $state = 1;
                } elseif ($ch === '"') {
                    $token .= $ch;
                    $stack[] = $state;
                    $state = 2;
                } elseif ($ch === "'") {
                    $token .= $ch;
                    $stack[] = $state;
                    $state = 3;
                } elseif ($ch === ',') {
                    if ($token !== '') {
                        $tokens[] = $token;
                        $token = '';
                    }
                    $layers[] = $tokens;
                    $tokens = [];
                } else {
                    $token .= $ch;
                }
            } elseif ($state === 1) {
                if ($ch === ')') {
                    $token .= $ch;
                    $tokens[] = $token;
                    $token = '';
                    $state = array_pop($stack) ?? 0;
                } elseif ($ch === '"') {
                    $token .= $ch;
                    $stack[] = $state;
                    $state = 2;
                } elseif ($ch === "'") {
                    $token .= $ch;
                    $stack[] = $state;
                    $state = 3;
                } else {
                    $token .= $ch;
                }
            } elseif ($state === 2) {
                $token .= $ch;
                if ($ch === '"') {
                    $state = array_pop($stack) ?? 0;
                }
            } elseif ($state === 3) {
                $token .= $ch;
                if ($ch === "'") {
                    $state = array_pop($stack) ?? 0;
                }
            }
        }
        if ($token !== '') {
            $tokens[] = $token;
        }
        if ($tokens !== []) {
            $layers[] = $tokens;
        }
        return $layers;
    }

    /**
     * @return array<string,mixed>
     */
    private static function defaultStyle(): array
    {
        return [
            'tag' => 'default',
            'fgcolor' => [0, 0, 0],
            'bgcolor' => [255, 255, 255],
            'font_size' => 16.0,
            'style_display' => null,
            'style_visibility' => null,
            'style_position' => null,
            'style_left' => null,
            'style_top' => null,
            'transform_hidden' => false,
        ];
    }

    private static function decodeEntities(string $value): string
    {
        if (!str_contains($value, '&')) {
            return $value;
        }
        return html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }
}
