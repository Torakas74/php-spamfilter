<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Prepares the HTML of a (possibly malicious) mail for viewing.
 *
 * Nothing is passed through from the original: the output is built anew from
 * permitted elements, attributes and CSS declarations, all texts and values are
 * escaped. Names with "sf-" belong to the filter: links and notices are elements
 * of their own that the mail's CSS cannot target. The notices are fixed with
 * !important, the mail's CSS loses its !important. Links cannot be clicked,
 * images are not loaded. In addition the result belongs in an iframe with an
 * empty sandbox attribute.
 */
final class MailHtml
{
    /** When the target domain is shown visibly behind a link; the tooltip always comes. */
    public const TARGET_MODES = ['suspicious', 'always', 'never'];

    private const TAGS = [
        'p', 'div', 'span', 'br', 'hr', 'b', 'strong', 'i', 'em', 'u', 's', 'small', 'big', 'sub', 'sup',
        'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'ul', 'ol', 'li', 'table', 'thead', 'tbody', 'tfoot', 'tr', 'td', 'th',
        'caption', 'blockquote', 'pre', 'code', 'center', 'font',
    ];

    /** These elements are dropped including their content; other unknown ones keep their content. */
    private const DROP = [
        'head', 'script', 'style', 'template', 'noscript', 'iframe', 'frame', 'frameset', 'object', 'embed',
        'applet', 'svg', 'math', 'canvas', 'audio', 'video', 'select', 'textarea', 'input', 'button',
        'title', 'meta', 'link', 'base',
    ];

    private const STYLES = [
        'color', 'background-color', 'font-family', 'font-size', 'font-weight', 'font-style', 'text-align',
        'text-decoration', 'line-height', 'vertical-align', 'width', 'max-width', 'height', 'display',
        'padding', 'padding-top', 'padding-right', 'padding-bottom', 'padding-left',
        'margin', 'margin-top', 'margin-right', 'margin-bottom', 'margin-left',
        'border', 'border-top', 'border-right', 'border-bottom', 'border-left', 'border-radius', 'border-collapse',
        'border-color', 'border-style', 'border-width', 'border-spacing', 'background', 'font', 'letter-spacing',
        'text-transform', 'white-space', 'min-width', 'max-height', 'min-height', 'table-layout', 'box-sizing',
        'float', 'clear', 'list-style', 'list-style-type', 'word-break',
    ];

    private const MAX_NODES = 8000;
    private const MAX_DEPTH = 100;
    private const MAX_LINKS = 100;
    private const MAX_CSS = 100000;

    private int $nodes = 0;

    private string $targetMode = 'suspicious';

    /** @var array<string,true> */
    private array $links = [];

    /**
     * @return array{document:string,links:array<int,string>} document is a complete HTML page for iframe srcdoc
     */
    public static function render(string $html, string $targetMode = 'suspicious'): array
    {
        $self = new self();
        $self->targetMode = in_array($targetMode, self::TARGET_MODES, true) ? $targetMode : 'suspicious';
        $body = '';
        $css = '';

        if (trim($html) !== '') {
            $dom = new \DOMDocument();
            $previous = libxml_use_internal_errors(true);
            // The declaration in front makes libxml read the text as UTF-8.
            $loaded = $dom->loadHTML('<?xml encoding="UTF-8">' . mb_scrub($html, 'UTF-8'), LIBXML_NONET);
            libxml_clear_errors();
            libxml_use_internal_errors($previous);

            if ($loaded && $dom->documentElement !== null) {
                $body = $self->node($dom->documentElement, 0);
                foreach ($dom->getElementsByTagName('style') as $style) {
                    if (strlen($css) < self::MAX_CSS) {
                        $css .= $style->textContent . "\n";
                    }
                }
                $css = self::stylesheet(substr($css, 0, self::MAX_CSS));
            }
        }

        $document = '<!doctype html><html><head><meta charset="utf-8">'
            . '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            . '<style>body{margin:12px;background:#fff;color:#1c2530;font:14px/1.5 sans-serif;overflow-wrap:anywhere}'
            . 'table{max-width:100%}sf-a{color:#2563eb;text-decoration:underline;cursor:help}</style>'
            . '<style>' . $css . '</style>'
            // The mail must neither hide nor move the filter's notices.
            . '<style>sf-ziel,sf-bild{display:inline!important;position:static!important;float:none!important;'
            . 'margin:0!important;padding:0 3px!important;width:auto!important;height:auto!important;min-width:0!important;'
            . 'max-width:none!important;max-height:none!important;font:11px/1.4 sans-serif!important;letter-spacing:normal!important;'
            . 'text-transform:none!important;text-decoration:none!important;white-space:normal!important;'
            . 'vertical-align:baseline!important;border:0!important;border-radius:3px!important;cursor:help}'
            . 'sf-ziel{color:#b45309!important;background:#fffbeb!important}'
            . 'sf-bild{color:#64748b!important;background:#eef2f7!important}</style></head><body>' . $body . '</body></html>';

        return ['document' => $document, 'links' => array_keys($self->links)];
    }

    private function node(\DOMNode $node, int $depth): string
    {
        if (++$this->nodes > self::MAX_NODES || $depth > self::MAX_DEPTH) {
            return '';
        }
        if ($node instanceof \DOMText) { // includes CDATA
            return self::e($node->data);
        }
        if (!$node instanceof \DOMElement) {
            return ''; // Comments, processing instructions
        }

        $tag = strtolower($node->nodeName);
        if (in_array($tag, self::DROP, true)) {
            return '';
        }
        if ($tag === 'img') {
            return $this->image($node);
        }

        $inner = '';
        foreach ($node->childNodes as $child) {
            $inner .= $this->node($child, $depth + 1);
        }

        if ($tag === 'a' || $tag === 'area') {
            return $this->link($node, $inner);
        }
        if ($tag === 'body') {
            return '<div' . $this->attributes($node, 'sf-body') . ">$inner</div>";
        }
        if (!in_array($tag, self::TAGS, true)) {
            return $inner;
        }
        if ($tag === 'br' || $tag === 'hr') {
            return "<$tag>";
        }

        return "<$tag" . $this->attributes($node) . ">$inner</$tag>";
    }

    private function attributes(\DOMElement $node, string $ownClass = ''): string
    {
        $out = '';
        $classes = $ownClass === '' ? [] : [$ownClass];
        foreach (preg_split('/\s+/', $node->getAttribute('class'), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $class) {
            if (preg_match('/^[A-Za-z0-9_-]{1,80}$/', $class) === 1 && stripos($class, 'sf-') !== 0) {
                $classes[] = $class;
            }
        }
        if ($classes !== []) {
            $out .= ' class="' . implode(' ', $classes) . '"';
        }
        if (preg_match('/^[A-Za-z0-9_-]{1,80}$/', $node->getAttribute('id')) === 1) {
            $out .= ' id="' . $node->getAttribute('id') . '"';
        }
        $patterns = [
            'align'       => '/^(left|right|center|justify)$/i',
            'valign'      => '/^(top|middle|bottom|baseline)$/i',
            'bgcolor'     => '/^#?[a-z0-9]{3,20}$/i',
            'color'       => '/^#?[a-z0-9]{3,20}$/i',
            'width'       => '/^\d{1,4}%?$/',
            'height'      => '/^\d{1,4}%?$/',
            'colspan'     => '/^\d{1,2}$/',
            'rowspan'     => '/^\d{1,2}$/',
            'cellpadding' => '/^\d{1,2}$/',
            'cellspacing' => '/^\d{1,2}$/',
            'border'      => '/^\d{1,2}$/',
            'size'        => '/^[+-]?\d$/',
            'face'        => '/^[a-z0-9 ,-]{1,80}$/i',
        ];
        foreach ($patterns as $name => $pattern) {
            $value = trim($node->getAttribute($name));
            if ($value !== '' && preg_match($pattern, $value) === 1) {
                $out .= " $name=\"" . self::e($value) . '"';
            }
        }

        $style = self::declarations($node->getAttribute('style'));
        if ($style !== '') {
            $out .= ' style="' . self::e($style) . '"';
        }

        return $out;
    }

    /** Keeps only permitted properties with harmless values. */
    private static function declarations(string $block): string
    {
        $out = [];
        foreach (explode(';', $block) as $declaration) {
            [$property, $value] = array_pad(explode(':', $declaration, 2), 2, '');
            $property = strtolower(trim($property));
            $value = trim((string) preg_replace('/!\s*important/i', '', $value));
            // Without backslash and without functions other than rgb()/rgba() there is no url().
            $plain = (string) preg_replace('/rgba?\([0-9 .,%]*\)/i', '', $value);
            if ($value !== '' && in_array($property, self::STYLES, true) && !str_contains($value, '/*')
                // Negative margins could push content including notices out of view.
                && !(str_starts_with($property, 'margin') && preg_match('/-\s*[\d.]/', $value) === 1)
                && preg_match('/^[#a-z0-9 .,%\'"\/\r\n\t-]*$/i', $plain) === 1
                && substr_count($value, '"') % 2 === 0 && substr_count($value, "'") % 2 === 0) {
                $out[] = "$property:$value";
            }
        }

        return implode(';', $out);
    }

    /** Rebuilds a stylesheet from its harmless rules; of the @ rules only @media remains. */
    private static function stylesheet(string $css, bool $insideMedia = false): string
    {
        $css = (string) preg_replace(['~/\*.*?(\*/|$)~s', '~<!--|-->~'], ' ', $css);
        $out = '';
        $length = strlen($css);
        $start = 0;
        while ($start < $length) {
            $open = $start + strcspn($css, '{;', $start);
            if ($open >= $length) {
                break;
            }
            $prelude = trim(substr($css, $start, $open - $start));
            if ($css[$open] === ';') {
                $start = $open + 1; // e.g. @import
                continue;
            }
            for ($depth = 1, $end = $open + 1; $end < $length; $end++) {
                $depth += $css[$end] === '{' ? 1 : ($css[$end] === '}' ? -1 : 0);
                if ($depth === 0) {
                    break;
                }
            }
            $block = substr($css, $open + 1, $end - $open - 1);
            $start = $end + 1;

            if (str_starts_with($prelude, '@')) {
                if (!$insideMedia && preg_match('/^@media\s+[a-z0-9 :(),.\r\n\t-]+$/i', $prelude) === 1) {
                    $inner = self::stylesheet($block, true);
                    $out .= $inner === '' ? '' : $prelude . '{' . $inner . '}';
                }
                continue;
            }
            $declarations = self::declarations($block);
            $selector = self::selector($prelude);
            if ($declarations !== '' && $selector !== '') {
                $out .= $selector . '{' . $declarations . '}';
            }
        }

        return $out;
    }

    private static function selector(string $prelude): string
    {
        // Without "<" the <style> element cannot be closed early.
        if (preg_match('/^[a-z0-9 .#,:_>+~*=\[\]"\'()^$|\r\n\t-]{1,500}$/i', $prelude) !== 1
            || stripos($prelude, 'sf-') !== false || stripos($prelude, 'url(') !== false
            || substr_count($prelude, '"') % 2 !== 0 || substr_count($prelude, "'") % 2 !== 0) {
            return '';
        }

        // Links and <body> exist in the output only as substitute elements.
        return (string) preg_replace(
            ['/:(link|visited)\b/i', '/(?<![\w.#=\["\':-])a(?![\w-])/i', '/(?<![\w.#=\["\':-])(body|html)(?![\w-])/i'],
            ['', 'sf-a', '.sf-body'],
            $prelude
        );
    }

    private function link(\DOMElement $node, string $inner): string
    {
        $href = $node->getAttribute('href');
        // Browsers ignore control characters and read "\" like "/" – so do we here.
        $url = trim((string) preg_replace('/[\x00-\x1F\x7F]+/', '', $href));
        if ($url === '' || $url[0] === '#') {
            return '<sf-a' . $this->attributes($node) . ">$inner</sf-a>";
        }

        $parts = parse_url(str_replace('\\', '/', $url));
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = (string) ($parts['host'] ?? '');
        if ($host !== '') {
            // Show umlaut and foreign-script domains in punycode form.
            if (preg_match('/[^\x20-\x7E]/', $host) === 1 && function_exists('idn_to_ascii')) {
                $host = idn_to_ascii($host) ?: $host;
            }
            $target = $host;
        } elseif ($scheme === 'mailto' || $scheme === 'tel') {
            $target = $scheme . ':' . explode('?', (string) ($parts['path'] ?? ''))[0];
        } else {
            $target = $scheme !== '' ? $scheme . ':' : '?';
        }

        $url = mb_substr($url, 0, 2000, 'UTF-8');
        if (count($this->links) < self::MAX_LINKS) {
            $this->links[$url] = true;
        }
        $title = ' title="' . self::e($url) . '"';
        $out = '<sf-a' . $this->attributes($node) . $title . '>' . $inner . '</sf-a>';

        $show = $this->targetMode === 'always'
            || ($this->targetMode === 'suspicious' && self::isSuspicious($parts ?: [], $node->textContent));

        return !$show ? $out : $out . ' <sf-ziel' . $title . '>→ '
            . self::e(mb_strimwidth($target, 0, 60, '…', 'UTF-8')) . '</sf-ziel>';
    }

    /**
     * Suspicious are: a protocol other than web/mail/phone, user information before
     * the domain, an IP address, a foreign-script domain and a link text with a
     * different domain.
     *
     * @param array<string,int|string> $parts result of parse_url()
     */
    private static function isSuspicious(array $parts, string $text): bool
    {
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if (!in_array($scheme, ['', 'http', 'https', 'mailto', 'tel'], true) || isset($parts['user'])) {
            return true;
        }

        $host = mb_strtolower(rtrim((string) ($parts['host'] ?? ''), '.'), 'UTF-8');
        if ($host !== '' && (preg_match('/^(\[|0x|[\d.]+$)/', $host) === 1
            || preg_match('/[^\x20-\x7E]|(^|\.)xn--/', $host) === 1)) {
            return true;
        }
        if ($scheme === 'mailto') {
            $host = mb_strtolower((string) preg_replace('/^.*@|\?.*$/', '', (string) ($parts['path'] ?? '')), 'UTF-8');
        }
        if ($host === '') {
            return false;
        }

        // If the link text names a domain, it has to match the target.
        preg_match_all('/(?<![\p{L}\p{N}.-])(?:[\p{L}\p{N}-]+\.)+\p{L}{2,}(?![\p{L}\p{N}-])/u', mb_strtolower($text, 'UTF-8'), $found);
        foreach ($found[0] as $named) {
            if (preg_match('/\.(pdf|jpe?g|png|gif|html?|php|zip|docx?|xlsx?)$/', $named) !== 1
                && self::baseDomain($named) !== self::baseDomain($host)) {
                return true;
            }
        }

        return false;
    }

    /** The last two parts, with endings such as "co.uk" the last three. */
    private static function baseDomain(string $host): string
    {
        $labels = explode('.', $host);
        $count = count($labels) > 2 && in_array($labels[count($labels) - 2], ['co', 'com', 'org', 'net', 'ac'], true) ? 3 : 2;

        return implode('.', array_slice($labels, -$count));
    }

    private function image(\DOMElement $node): string
    {
        // Do not show tracking pixels.
        foreach (['width', 'height'] as $side) {
            if (in_array(trim($node->getAttribute($side)), ['0', '1'], true)) {
                return '';
            }
        }
        $alt = trim($node->getAttribute('alt'));
        $label = Lang::t('mail.image', 'Image');

        return '<sf-bild>[' . self::e($alt === '' ? $label : $label . ': ' . mb_strimwidth($alt, 0, 80, '…', 'UTF-8')) . ']</sf-bild>';
    }

    private static function e(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
