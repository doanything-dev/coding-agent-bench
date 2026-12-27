"""Rule validation, matching and alert streaming."""

import re

from .errors import RuleError
from .selection import compile_selection, matches_compiled


# --- Condition tokenizer/parser -------------------------------------------

_TOKEN_RE = re.compile(r"\s*(?:(\(|\))|([^\s()]+))")


def _tokenize(condition):
    tokens = []
    pos = 0
    length = len(condition)
    while pos < length:
        match = _TOKEN_RE.match(condition, pos)
        if not match:
            raise RuleError(f"syntax error in condition: {condition!r}")
        pos = match.end()
        if match.group(1):
            tokens.append(("paren", match.group(1)))
        else:
            tokens.append(("word", match.group(2)))
    return tokens


class _Parser:
    def __init__(self, tokens, names, condition):
        self.tokens = tokens
        self.pos = 0
        self.names = names
        self.condition = condition

    def _peek(self):
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def _error(self, message):
        raise RuleError(f"syntax error in condition {self.condition!r}: {message}")

    def parse(self):
        if not self.tokens:
            self._error("empty condition")
        node = self._parse_or()
        if self.pos != len(self.tokens):
            self._error("unexpected token")
        return node

    def _parse_or(self):
        nodes = [self._parse_and()]
        while True:
            token = self._peek()
            if token and token[0] == "word" and token[1].lower() == "or":
                self.pos += 1
                nodes.append(self._parse_and())
            else:
                break
        return ("or", nodes) if len(nodes) > 1 else nodes[0]

    def _parse_and(self):
        nodes = [self._parse_not()]
        while True:
            token = self._peek()
            if token and token[0] == "word" and token[1].lower() == "and":
                self.pos += 1
                nodes.append(self._parse_not())
            else:
                break
        return ("and", nodes) if len(nodes) > 1 else nodes[0]

    def _parse_not(self):
        token = self._peek()
        if token and token[0] == "word" and token[1].lower() == "not":
            self.pos += 1
            return ("not", self._parse_not())
        return self._parse_primary()

    def _matches_pattern(self, pattern, allow_them):
        if allow_them and pattern.lower() == "them":
            return list(self.names)
        if pattern.endswith("*"):
            prefix = pattern[:-1]
            return [name for name in self.names if name.startswith(prefix)]
        if pattern in self.names:
            return [pattern]
        return []

    def _parse_primary(self):
        token = self._peek()
        if token is None:
            self._error("unexpected end of condition")

        if token == ("paren", "("):
            self.pos += 1
            node = self._parse_or()
            closing = self._peek()
            if closing != ("paren", ")"):
                self._error("missing closing parenthesis")
            self.pos += 1
            return node

        if token[0] != "word":
            self._error(f"unexpected {token[1]!r}")

        word = token[1]

        lower = word.lower()
        next_token = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else None
        followed_by_of = (
            next_token is not None and next_token[0] == "word" and next_token[1].lower() == "of"
        )

        # Check for "N of PATTERN", "all of PATTERN", "any of PATTERN".
        if lower in ("all", "any") and followed_by_of:
            self.pos += 2
            pattern_token = self._peek()
            if not pattern_token or pattern_token[0] != "word":
                self._error("expected pattern after 'of'")
            self.pos += 1
            matched = self._matches_pattern(pattern_token[1], allow_them=True)
            if not matched:
                self._error(f"pattern {pattern_token[1]!r} matches no selection")
            if lower == "all":
                return ("and", [("sel", name) for name in matched])
            return ("or", [("sel", name) for name in matched])

        if word.isdigit():
            # Could be "N of PATTERN"; a bare integer is not a selection.
            if not followed_by_of:
                self._error(f"unexpected token {word!r}")
            if int(word) <= 0:
                self._error(f"invalid count {word!r}")
            self.pos += 2
            pattern_token = self._peek()
            if not pattern_token or pattern_token[0] != "word":
                self._error("expected pattern after 'of'")
            self.pos += 1
            matched = self._matches_pattern(pattern_token[1], allow_them=True)
            if not matched:
                self._error(f"pattern {pattern_token[1]!r} matches no selection")
            return ("count", int(word), matched)

        # Plain selection name.
        if word not in self.names:
            self._error(f"unknown selection {word!r}")
        self.pos += 1
        return ("sel", word)


def _eval(node, compiled, event):
    kind = node[0]
    if kind == "sel":
        return matches_compiled(compiled[node[1]], event)
    if kind == "not":
        return not _eval(node[1], compiled, event)
    if kind == "and":
        return all(_eval(child, compiled, event) for child in node[1])
    if kind == "or":
        return any(_eval(child, compiled, event) for child in node[1])
    if kind == "count":
        count, names = node[1], node[2]
        hits = 0
        for name in names:
            if matches_compiled(compiled[name], event):
                hits += 1
                if hits >= count:
                    return True
        return False
    raise AssertionError(f"unknown node {kind!r}")


# --- Rule compilation -----------------------------------------------------


def _compile_rule(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a mapping")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("missing detection")
    if "condition" not in detection:
        raise RuleError("missing condition")

    condition = detection["condition"]
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")

    selection_names = [key for key in detection if key != "condition"]
    compiled = {}
    for name in selection_names:
        compiled[name] = compile_selection(detection[name])

    tokens = _tokenize(condition)
    parser = _Parser(tokens, set(selection_names), condition)
    ast = parser.parse()
    return ast, compiled


def validate(rule):
    _compile_rule(rule)


def match(rule, event):
    ast, compiled = _compile_rule(rule)
    return _eval(ast, compiled, event)


def run(rule, events):
    ast, compiled = _compile_rule(rule)
    title = rule.get("title")
    threshold = rule.get("threshold")

    if threshold is None:
        return [
            {"title": title, "ts": event["ts"]}
            for event in events
            if _eval(ast, compiled, event)
        ]

    count = threshold.get("count")
    seconds = threshold.get("seconds")
    by = threshold.get("by")
    if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
        raise RuleError("threshold count must be a positive integer")

    groups = {}
    alerts = []
    for event in events:
        if not _eval(ast, compiled, event):
            continue
        if by not in event:
            continue
        key = event[by]
        # Group by the value as it is in the event, but hash safely.
        group_key = (type(key).__name__, key)
        stamps = groups.get(group_key)
        if stamps is None:
            stamps = []
            groups[group_key] = stamps
        stamps.append(event["ts"])
        # Remove timestamps that are too old to be part of a window.
        # Keep only those with ts >= current_ts - seconds.
        ts = event["ts"]
        while stamps and ts - stamps[0] > seconds:
            stamps.pop(0)
        if len(stamps) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            groups[group_key] = []

    return alerts
