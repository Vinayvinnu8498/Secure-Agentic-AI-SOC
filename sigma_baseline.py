"""P9 step 3b: rule baseline. A small Sigma matcher for Windows process-creation rules.

Plan: docs/P9_COMMAND_LINE_PLAN.md ("Baseline: the rules"). Rules come from SigmaHQ (Detection Rule License 1.1);
every match reports the rule's title, id and author, as the licence requires.

Supported: fields CommandLine, Image, OriginalFileName; modifiers contains, startswith, endswith, all, re (with
i/m/s), windash, base64offset; wildcards * and ?; null values; conditions with and/or/not, parentheses,
"1 of x*", "all of x*", "1 of them", "all of them". Anything else is rejected when the rule set is built, so a rule
is either evaluated exactly or not at all.
"""
import base64
import itertools
import json
import re
from functools import lru_cache
from pathlib import Path

FIELDS = frozenset({"CommandLine", "Image", "OriginalFileName"})
MODIFIERS = frozenset({"contains", "startswith", "endswith", "all", "re", "windash", "base64offset", "i", "m", "s"})
WINDASH_CHARS = ("-", "/", "\u2013", "\u2014", "\u2015")
DEFAULT_RULES = Path(__file__).resolve().parent / "evaluations" / "p9" / "sigma_process_creation_rules.json"


class SigmaRuleError(ValueError):
    pass


# --- values -------------------------------------------------------------------------------------------------

def _wildcard_regex(value):
    """Sigma plain value -> regex body. * and ? are wildcards; \\*, \\? and \\\\ are literals."""
    out, i = [], 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    return "".join(out)


def _windash_variants(value):
    positions = [m.start() for m in re.finditer(r"\B[-/]\b", value)]
    if not positions:
        return [value]
    variants = []
    for combo in itertools.product(WINDASH_CHARS, repeat=len(positions)):
        chars = list(value)
        for pos, dash in zip(positions, combo):
            chars[pos] = dash
        variants.append("".join(chars))
    return variants


def _base64offset_variants(value):
    raw = value.encode("utf-8")
    starts, ends = (0, 2, 3), (None, -3, -2)
    return [base64.b64encode(b" " * i + raw)[starts[i]:ends[(len(raw) + i) % 3]].decode("ascii") for i in range(3)]


def _compile_value(value, modifiers):
    """One Sigma value plus modifiers -> list of compiled regexes (any may match)."""
    if value is None:
        return None
    value = str(value)
    if "re" in modifiers:
        flags = (re.IGNORECASE if "i" in modifiers else 0) | (re.MULTILINE if "m" in modifiers else 0) \
            | (re.DOTALL if "s" in modifiers else 0)
        return [re.compile(value, flags)]
    values = [value]
    if "windash" in modifiers:
        values = [v for item in values for v in _windash_variants(item)]
    if "base64offset" in modifiers:
        if "contains" not in modifiers:
            raise SigmaRuleError("base64offset needs contains")
        values = [v for item in values for v in _base64offset_variants(item)]
        # base64 text is case-sensitive; match it exactly as a substring
        return [re.compile(re.escape(v)) for v in values]
    patterns = []
    for item in values:
        body = _wildcard_regex(item)
        if "contains" in modifiers:
            body = ".*" + body + ".*"
        elif "startswith" in modifiers:
            body = body + ".*"
        elif "endswith" in modifiers:
            body = ".*" + body
        patterns.append(re.compile(r"\A(?:" + body + r")\Z", re.IGNORECASE | re.DOTALL))
    return patterns


# --- detection items -------------------------------------------------------------------------------------------

def _compile_field(key, values):
    parts = key.split("|")
    field, modifiers = parts[0], set(parts[1:])
    if field not in FIELDS:
        raise SigmaRuleError(f"unsupported field {field}")
    if not modifiers <= MODIFIERS:
        raise SigmaRuleError(f"unsupported modifier {sorted(modifiers - MODIFIERS)}")
    values = values if isinstance(values, list) else [values]
    if not values:
        raise SigmaRuleError("empty value list")
    compiled = []
    for value in values:
        if isinstance(value, (dict, list, float)):
            raise SigmaRuleError("unsupported value type")
        compiled.append(_compile_value(value, modifiers))
    return field, ("all" in modifiers), compiled


def _compile_selection(definition):
    if isinstance(definition, dict):
        return [[_compile_field(key, value) for key, value in definition.items()]]
    if isinstance(definition, list) and definition and all(isinstance(item, dict) for item in definition):
        return [[_compile_field(key, value) for key, value in item.items()] for item in definition]
    raise SigmaRuleError("keyword or unsupported selection")


def _field_matches(event, field, match_all, compiled):
    text = event.get(field)

    def one(patterns):
        if patterns is None:  # null: field absent or empty
            return not text
        # Plain values are anchored (\A...\Z); re and base64offset values search anywhere.
        return text is not None and any(p.search(text) for p in patterns)

    results = (one(patterns) for patterns in compiled)
    return all(results) if match_all else any(results)


def _selection_matches(event, selection):
    return any(all(_field_matches(event, *item) for item in alternative) for alternative in selection)


# --- conditions ----------------------------------------------------------------------------------------------

_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _tokenize(condition):
    tokens, pos = [], 0
    while pos < len(condition):
        m = _TOKEN.match(condition, pos)
        if not m:
            if condition[pos:].strip():
                raise SigmaRuleError("unsupported condition syntax")
            break
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


def _parse_condition(condition, names):
    tokens = _tokenize(condition)
    pos = [0]

    def peek():
        return tokens[pos[0]].lower() if pos[0] < len(tokens) else None

    def take():
        pos[0] += 1
        return tokens[pos[0] - 1]

    def group(pattern):
        if pattern == "them":
            selected = sorted(n for n in names if not n.startswith("_"))
        else:
            rx = re.compile(r"\A" + re.escape(pattern).replace(r"\*", ".*") + r"\Z")
            selected = sorted(n for n in names if rx.match(n))
        if not selected:
            raise SigmaRuleError(f"no selection matches {pattern}")
        return selected

    def primary():
        tok = peek()
        if tok is None:
            raise SigmaRuleError("unexpected end of condition")
        if tok == "(":
            take()
            node = expr()
            if peek() != ")":
                raise SigmaRuleError("missing )")
            take()
            return node
        if tok == "not":
            take()
            return ("not", primary())
        if tok in {"1", "all", "any"} and pos[0] + 1 < len(tokens) and tokens[pos[0] + 1].lower() == "of":
            quant = take().lower()
            take()
            members = group(take())
            return ("all" if quant == "all" else "any", [("sel", n) for n in members])
        name = take()
        if name not in names:
            raise SigmaRuleError(f"unknown selection {name}")
        return ("sel", name)

    def conjunction():
        node = primary()
        while peek() == "and":
            take()
            node = ("all", [node, primary()])
        return node

    def expr():
        node = conjunction()
        while peek() == "or":
            take()
            node = ("any", [node, conjunction()])
        return node

    tree = expr()
    if pos[0] != len(tokens):
        raise SigmaRuleError("trailing condition tokens")
    return tree


def _evaluate(node, event, selections):
    kind = node[0]
    if kind == "sel":
        return _selection_matches(event, selections[node[1]])
    if kind == "not":
        return not _evaluate(node[1], event, selections)
    results = (_evaluate(child, event, selections) for child in node[1])
    return all(results) if kind == "all" else any(results)


# --- rules ---------------------------------------------------------------------------------------------------

def compile_rule(rule):
    """Rule dict (id, title, author, level, detection) -> compiled rule, or SigmaRuleError."""
    detection = dict(rule["detection"])
    condition = detection.pop("condition", None)
    if not isinstance(condition, str):
        raise SigmaRuleError("condition must be a single string")
    selections = {name: _compile_selection(definition) for name, definition in detection.items()}
    return {"id": rule["id"], "title": rule["title"], "author": rule.get("author", ""),
            "level": rule["level"], "tree": _parse_condition(condition, set(selections)),
            "selections": selections}


def event_from_command_line(command_line):
    """Process-creation fields from a command line alone.

    Image is the first token. A bare name (no folder) is assumed to run from C:\\Windows\\System32, as
    Windows tools in the test data do; .exe is added when no extension is given. OriginalFileName is assumed equal
    to the image name (no renamed binaries). Both assumptions are stated in docs/P9_PROGRESS.md.
    """
    text = command_line.strip()
    m = re.match(r'"([^"]+)"|(\S+)', text)
    first = (m.group(1) or m.group(2)) if m else ""
    name = re.split(r"[\\/]", first)[-1]
    if "." not in name:
        name += ".exe"
    image = first if ("\\" in first or "/" in first) else "C:\\Windows\\System32\\" + name
    if "." not in re.split(r"[\\/]", image)[-1]:
        image += ".exe"
    return {"CommandLine": command_line, "Image": image, "OriginalFileName": name}


@lru_cache(maxsize=4)
def load_rules(path=DEFAULT_RULES):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return tuple(compile_rule(rule) for rule in data["rules"])


def match(command_line, rules=None):
    """Matching rules for one command line: list of {id, title, author, level}."""
    event = event_from_command_line(command_line)
    hits = []
    for rule in (load_rules() if rules is None else rules):
        if _evaluate(rule["tree"], event, rule["selections"]):
            hits.append({k: rule[k] for k in ("id", "title", "author", "level")})
    return hits
