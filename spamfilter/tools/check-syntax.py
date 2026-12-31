"""Lightweight PHP syntax check: bracket balance taking strings and comments
into account, plus a search for unexpected non-ASCII characters."""
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
problems = []
checked = 0

for path in sorted(ROOT.rglob("*.php")):
    if "vendor" in path.parts:
        continue
    text = path.read_text(encoding="utf-8")
    checked += 1

    if not text.startswith("<?php") and not text.startswith("#!"):
        problems.append(f"{path}: beginnt nicht mit <?php")
    if text.startswith("#!"):
        end = text.find("\n")
        text = text[end + 1:]

    # Find non-ASCII (Chinese/Russian) in code
    for lineno, line in enumerate(text.splitlines(), 1):
        for ch in line:
            if ord(ch) > 0x2FFF and not (0x3000 <= ord(ch) <= 0x30FF):
                problems.append(f"{path}:{lineno}: unerwartetes Zeichen {ch!r} (U+{ord(ch):04X})")
                break

    stack = []
    pairs = {")": "(", "]": "[", "}": "{"}
    i = 0
    n = len(text)
    line = 1
    in_php = False
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if not in_php:
            if text.startswith("<?php", i):
                in_php = True
                i += 5
                continue
            if text.startswith("<?=", i):
                in_php = True
                i += 3
                continue
            i += 1
            continue
        if text.startswith("?>", i):
            in_php = False
            i += 2
            continue
        # Comments
        if text.startswith("//", i) or ch == "#":
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j == -1:
                problems.append(f"{path}:{line}: nicht geschlossener Blockkommentar")
                break
            line += text.count("\n", i, j)
            i = j + 2
            continue
        # Strings
        if ch in "'\"":
            quote = ch
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                if text[i] == "\n":
                    line += 1
                i += 1
            else:
                problems.append(f"{path}:{line}: nicht geschlossener String {quote}")
            continue
        # Heredoc
        if text.startswith("<<<", i):
            m = re.match(r"<<<[ \t]*(['\"]?)([A-Za-z_]+)\1\r?\n", text[i:])
            if m:
                label = m.group(2)
                end = re.search(r"\n[ \t]*" + label + r"\b", text[i + m.end():])
                if not end:
                    problems.append(f"{path}:{line}: nicht geschlossenes Heredoc <<<{label}")
                    break
                line += text.count("\n", i, i + m.end() + end.end())
                i += m.end() + end.end()
                continue
        if ch in "([{":
            stack.append((ch, line))
            i += 1
            continue
        if ch in ")]}":
            if not stack:
                problems.append(f"{path}:{line}: unerwartetes {ch!r}")
            else:
                open_ch, open_line = stack.pop()
                if open_ch != pairs[ch]:
                    problems.append(
                        f"{path}:{line}: {ch!r} passt nicht zu {open_ch!r} (Zeile {open_line})"
                    )
            i += 1
            continue
        i += 1

    if stack:
        for open_ch, open_line in stack:
            problems.append(f"{path}:{open_line}: {open_ch!r} wird nicht geschlossen")

print(f"{checked} PHP-Dateien geprüft.")
if problems:
    print(f"\n{len(problems)} Beanstandungen:")
    for p in problems:
        print("  " + p)
    sys.exit(1)
print("Keine Beanstandungen.")
