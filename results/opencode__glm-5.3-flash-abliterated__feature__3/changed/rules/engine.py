"""Rule engine: condition parsing/evaluation, validate, match, run."""

import re

from .errors import RuleError
from .selection import _validate_selection, matches

_TOKEN_RE = re.compile(r"[()]|[^\s()]+")
_NUMBER_RE = re.compile(r"\d+\Z")


def _tokenize(condition):
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    return _TOKEN_RE.findall(condition)


class _Parser:
    """Recursive-descent parser: or < and < not, with parentheses."""

    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def advance(self):
        token = self.peek()
        self.pos += 1
        return token

    def parse(self):
        node = self.parse_or()
        if self.peek() is not None:
            raise RuleError("condition syntax error at %r" % self.peek())
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek() is not None and self.peek().lower() == "or":
            self.advance()
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.peek() is not None and self.peek().lower() == "and":
            self.advance()
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self):
        token = self.peek()
        if token is None:
            raise RuleError("condition syntax error: unexpected end")
        if token.lower() == "not":
            self.advance()
            return ("not", self.parse_not())
        if token == "(":
            self.advance()
            node = self.parse_or()
            if self.advance() != ")":
                raise RuleError("condition syntax error: missing )")
            return node
        return self.parse_atom()

    def parse_atom(self):
        token = self.peek()
        if token is None:
            raise RuleError("condition syntax error: unexpected end")
        if token in (")",):
            raise RuleError("condition syntax error at %r" % token)
        if token.lower() == "all" and self._next_is_of():
            self.advance()  # "all"
            self.advance()  # "of"
            pattern = self.advance()
            if pattern is None or pattern in ("(", ")"):
                raise RuleError("condition syntax error: missing pattern after of")
            return ("of", None, pattern)
        if _NUMBER_RE.match(token) and self._next_is_of():
            count = int(token)
            if count < 1:
                raise RuleError("N of pattern requires N >= 1")
            self.advance()  # number
            self.advance()  # "of"
            pattern = self.advance()
            if pattern is None or pattern in ("(", ")"):
                raise RuleError("condition syntax error: missing pattern after of")
            return ("of", count, pattern)
        self.advance()
        if self._next_is_of():
            raise RuleError("condition syntax error: N of pattern needs a number")
        return ("sel", token)

    def _next_is_of(self):
        nxt = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else None
        return nxt is not None and nxt.lower() == "of"


def parse_condition(condition):
    """Parse a condition string into an AST. Raises RuleError."""
    return _Parser(_tokenize(condition)).parse()


def expand_pattern(pattern, names):
    """Expand `them` / `prefix*` / exact name into a list of selection names."""
    if pattern.lower() == "them":
        return list(names)
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        return [n for n in names if n.startswith(prefix)]
    return [pattern] if pattern in names else []


def _validate_node(node, names):
    kind = node[0]
    if kind == "sel":
        if node[1] not in names:
            raise RuleError("unknown selection name: %r" % node[1])
    elif kind == "of":
        if not expand_pattern(node[2], names):
            raise RuleError("pattern %r matches no selection" % node[2])
    elif kind == "not":
        _validate_node(node[1], names)
    else:  # and / or
        _validate_node(node[1], names)
        _validate_node(node[2], names)


def _eval_node(node, results):
    kind = node[0]
    if kind == "sel":
        return results[node[1]]
    if kind == "of":
        matched_names = expand_pattern(node[2], results)
        matched = sum(1 for name in matched_names if results[name])
        return matched == len(matched_names) if node[1] is None else matched >= node[1]
    if kind == "not":
        return not _eval_node(node[1], results)
    left = _eval_node(node[1], results)
    right = _eval_node(node[2], results)
    return (left and right) if kind == "and" else (left or right)


def _selection_names(detection):
    return [key for key in detection if key != "condition"]


def validate(rule):
    """Raise RuleError if the rule is invalid."""
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")
    names = _selection_names(detection)
    for name in names:
        _validate_selection(detection[name])
    node = parse_condition(detection["condition"])
    _validate_node(node, names)


def _evaluate(rule, event):
    """validate() + evaluate the rule against one event."""
    validate(rule)
    detection = rule["detection"]
    node = parse_condition(detection["condition"])
    results = {
        name: matches(detection[name], event)
        for name in _selection_names(detection)
    }
    return _eval_node(node, results)


def match(rule, event):
    """True if the event matches the rule. Threshold is ignored."""
    return _evaluate(rule, event)


def run(rule, events):
    """Run the rule over a ts-ordered list of events, returning alerts."""
    detection = rule.get("detection") or {}
    threshold = rule.get("threshold")
    alerts = []
    if not threshold:
        for event in events:
            if _evaluate(rule, event):
                alerts.append({"title": rule["title"], "ts": event["ts"]})
        return alerts

    if not isinstance(threshold, dict):
        raise RuleError("threshold must be a dict")
    count = threshold.get("count")
    seconds = threshold.get("seconds")
    if not isinstance(count, int) or isinstance(count, bool) or count < 1:
        raise RuleError("threshold count must be a positive integer")
    if not isinstance(seconds, int) or isinstance(seconds, bool) or seconds < 0:
        raise RuleError("threshold seconds must be a non-negative integer")
    by = threshold.get("by")

    groups = {}
    for event in events:
        if not _evaluate(rule, event):
            continue
        if by is not None:
            if by not in event:
                continue
            key = event[by]
        else:
            key = None
        ts = event["ts"]
        window = groups.setdefault(key, [])
        window.append(ts)
        while window and ts - window[0] > seconds:
            window.pop(0)
        if len(window) >= count:
            alerts.append({"title": rule["title"], "ts": ts, "key": key})
            groups[key] = []
    return alerts
