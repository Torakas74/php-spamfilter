"""Consistency check: referenced app classes and DB columns."""
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
SRC = ROOT / "src"
problems = []

# 1) use App\...;  -> the file must exist
class_index = {}
for path in SRC.rglob("*.php"):
    rel = path.relative_to(SRC).with_suffix("")
    fqcn = "App\\" + "\\".join(rel.parts)
    class_index[fqcn.lower()] = path

used = set()
for path in ROOT.rglob("*.php"):
    if "vendor" in path.parts:
        continue
    text = path.read_text(encoding="utf-8")
    for m in re.finditer(r"^\s*use\s+(App\\[A-Za-z0-9_\\]+)\s*;", text, re.M):
        used.add((path, m.group(1)))

for path, fqcn in sorted(used):
    if fqcn.lower() not in class_index:
        problems.append(f"{path.relative_to(ROOT)}: Klasse {fqcn} nicht gefunden")

# 2) Fully qualified uses App\X\Y::  (without use)
for path in ROOT.rglob("*.php"):
    if "vendor" in path.parts:
        continue
    text = path.read_text(encoding="utf-8")
    for m in re.finditer(r"\\?(App\\[A-Za-z0-9_\\]+)::", text):
        fqcn = m.group(1)
        if fqcn.lower() not in class_index:
            problems.append(f"{path.relative_to(ROOT)}: Klasse {fqcn} nicht gefunden")

# 2b) Unqualified uses Foo:: have to be imported (use App\...\Foo)
#     or live in the same namespace. Catches e.g. "Config::" without "use App\Config\Config;".
php_builtins = {
    "PDO", "PDOStatement", "DateTime", "DateTimeImmutable", "DateTimeZone", "DateInterval",
    "Throwable", "Exception", "Error", "ErrorException", "RuntimeException", "LogicException",
    "InvalidArgumentException", "TypeError", "ValueError", "ArrayAccess", "Iterator",
    "IteratorAggregate", "Countable", "JsonSerializable", "Stringable", "Traversable",
    "Closure", "Generator", "WeakMap", "SplObjectStorage", "ArrayObject", "RecursiveArrayIterator",
    "RecursiveIteratorIterator", "SimpleXMLElement", "DOMDocument", "finfo", "ZipArchive",
    "CURLFile", "IntlDateFormatter", "NumberFormatter", "Collator", "Normalizer", "Random\\Randomizer",
}
for path in ROOT.rglob("*.php"):
    if "vendor" in path.parts:
        continue
    text = path.read_text(encoding="utf-8")
    # Remove comments so that mentions in doc comments do not count.
    scan = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    scan = re.sub(r"(?m)//.*$", "", scan)
    scan = re.sub(r"(?m)^\s*#.*$", "", scan)
    # use imports (incl. "use X as Y")
    aliases = set()
    for m in re.finditer(r"^\s*use\s+([A-Za-z0-9_\\]+)(?:\s+as\s+([A-Za-z0-9_]+))?\s*;", scan, re.M):
        fq = m.group(1)
        aliases.add(m.group(2) or fq.split("\\")[-1])
    # own namespace
    ns = ""
    mns = re.search(r"^\s*namespace\s+([A-Za-z0-9_\\]+)\s*;", scan, re.M)
    if mns:
        ns = mns.group(1).lower()
    # class declarations in the file itself
    own = set(re.findall(r"\b(?:class|interface|trait|enum)\s+([A-Za-z0-9_]+)", scan))
    # unqualified calls: Foo:: (not \Foo:: and not Some\Foo::)
    for m in re.finditer(r"(?<![\\A-Za-z0-9_])([A-Z][A-Za-z0-9_]*)::", scan):
        name = m.group(1)
        if name in aliases or name in own or name in php_builtins:
            continue
        if name in {"self", "static", "parent"}:
            continue
        # same namespace: does the class exist as App\<ns>\<name>?
        if ns.startswith("app\\"):
            fq = "app\\" + ns[len("app\\"):] + "\\" + name.lower()
            if fq in class_index:
                continue
        line = text[: m.start()].count("\n") + 1
        problems.append(f"{path.relative_to(ROOT)}:{line}: Klasse {name} verwendet, aber nicht importiert (use fehlt?)")

# 3) Collect columns from schema.sql
schema = (ROOT / "database" / "schema.sql").read_text(encoding="utf-8")
tables = set(re.findall(r"CREATE TABLE IF NOT EXISTS `([a-z_]+)`", schema))
columns = set(re.findall(r"`([a-z_]+)`\s+[A-Z]", schema))
columns |= tables
columns |= {"count", "value", "name", "status", "points", "label", "detail", "reason",
            "message", "uid", "subject", "from_addr", "score", "created_at", "updated_at",
            "spam_total", "ham_total", "vocab"}

# 4) In code: SELECT ... FROM `table` and `column` in INSERT/UPDATE
for path in ROOT.rglob("*.php"):
    if "vendor" in path.parts:
        continue
    text = path.read_text(encoding="utf-8")
    for m in re.finditer(r"`([a-z_]+)`", text):
        col = m.group(1)
        if col in {"key", "id", "ip"}:
            continue
        if col not in columns and not col.startswith("sf_"):
            line = text[: m.start()].count("\n") + 1
            problems.append(f"{path.relative_to(ROOT)}:{line}: unbekannte Spalte `{col}`")

print(f"{len(class_index)} Klassen, {len(used)} use-Statements geprüft.")
if problems:
    print(f"\n{len(problems)} Beanstandungen:")
    for p in sorted(set(problems)):
        print("  " + p)
    sys.exit(1)
print("Keine Beanstandungen.")
