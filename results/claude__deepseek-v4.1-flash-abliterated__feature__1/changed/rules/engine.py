import re

from .errors import RuleError
from .selection import matches, validate_selection

_TOKEN_RE = re.compile(r"\s*(?:(\(|\))|([A-Za-z_][A-Za-z0-9_*]*)|([0-9]+))")


def _tokenize(text):
    if not isinstance(text, str):
        raise RuleError("condition must be a string")
    tokens = []
    pos = 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        match = _TOKEN_RE.match(text, pos)
        if not match or match.end() == pos:
            raise RuleError(f"invalid token in condition at position {pos}")
        opening, ident, number = match.groups()
        if opening:
            tokens.append(("paren", opening))
        elif ident is not None:
            tokens.append(("word", ident))
        else:
            if ident is None and number is None:
                raise RuleError("invalid token")
            tokens.append(("number", int(number)))
        pos = match.end()
    return tokens


class _Parser:
    def __init__(self, tokens, selections):
        self.tokens = tokens
        self.pos = 0
        self.selections = selections

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        token = self.peek()
        if token is None:
            raise RuleError("unexpected end of condition")
        self.pos += 1
        return token

    def parse(self):
        node = self.parse_or()
        if self.peek() is not None:
            raise RuleError(f"unexpected token in condition: {self.peek()[1]!r}")
        return node

    def parse_or(self):
        node = self.parse_and()
        while self._peek_word("or"):
            self.take()
            right = self.parse_and()
            node = ("or", node, right)
        return node

    def parse_and(self):
        node = self.parse_not()
        while self._peek_word("and"):
            self.take()
            right = self.parse_not()
            node = ("and", node, right)
        return node

    def parse_not(self):
        if self._peek_word("not"):
            self.take()
            return ("not", self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        token = self.peek()
        if token is None:
            raise RuleError("unexpected end of condition")
        kind, value = token
        if kind == "paren":
            if value != "(":
                raise RuleError("unexpected ')' in condition")
            self.take()
            node = self.parse_or()
            closing = self.take()
            if closing != ("paren", ")"):
                raise RuleError("expected ')' in condition")
            return node
        if kind == "word" and value.lower() == "all" and self._peek_word("of", offset=1):
            self.take()
            self.take()
            return ("of", None, self.parse_pattern())
        if kind == "number":
            self.take()
            if not self._peek_word("of"):
                raise RuleError(f"expected 'of' after {value}")
            if value < 1:
                raise RuleError("threshold N in condition must be positive")
            self.take()
            return ("of", value, self.parse_pattern())
        if kind == "word" and value.lower() == "of":
            raise RuleError("expected selection name before 'of'")
        if kind == "word":
            self.take()
            return ("sel", value)
        raise RuleError(f"unexpected token in condition: {value!r}")

    def parse_pattern(self):
        token = self.take()
        if token[0] != "word":
            raise RuleError("expected pattern after 'of'")
        return token[1]

    def _peek_word(self, word, offset=0):
        index = self.pos + offset
        if index >= len(self.tokens):
            return False
        kind, value = self.tokens[index]
        return kind == "word" and value.lower() == word


def _compile_condition(condition, selections):
    tokens = _tokenize(condition)
    if not tokens:
        raise RuleError("empty condition")
    parser = _Parser(tokens, selections)
    tree = parser.parse()
    return _resolve_tree(tree, selections)


def _resolve_tree(node, selections):
    kind = node[0]
    if kind == "sel":
        if node[1] not in selections:
            raise RuleError(f"unknown selection: {node[1]!r}")
        return node
    if kind == "not":
        return ("not", _resolve_tree(node[1], selections))
    if kind in ("and", "or"):
        return (kind, _resolve_tree(node[1], selections), _resolve_tree(node[2], selections))
    if kind == "of":
        return ("of", node[1], tuple(_resolve_pattern(node[2], selections)))
    raise RuleError("internal condition error")


def _resolve_pattern(pattern, selections):
    if pattern.lower() == "them":
        names = list(selections)
        if not names:
            raise RuleError("pattern matches no selection: 'them'")
        return names
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        names = [n for n in selections if n.startswith(prefix)]
        if not names:
            raise RuleError(f"pattern matches no selection: {pattern!r}")
        return names
    if pattern not in selections:
        raise RuleError(f"unknown selection: {pattern!r}")
    return [pattern]


def _eval(node, selections, event):
    kind = node[0]
    if kind == "sel":
        return matches(selections[node[1]], event)
    if kind == "not":
        return not _eval(node[1], selections, event)
    if kind == "and":
        return _eval(node[1], selections, event) and _eval(node[2], selections, event)
    if kind == "or":
        return _eval(node[1], selections, event) or _eval(node[2], selections, event)
    if kind == "of":
        needed = node[1]
        names = node[2]
        count = sum(1 for name in names if matches(selections[name], event))
        if needed is None:
            return count == len(names)
        return count >= needed
    raise RuleError("internal condition error")


def _selections_of(detection):
    return {key: value for key, value in detection.items() if key != "condition"}


def _prepare(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("missing detection")
    if "condition" not in detection:
        raise RuleError("missing condition")
    selections = _selections_of(detection)
    for name, selection in selections.items():
        try:
            validate_selection(selection)
        except RuleError as exc:
            raise RuleError(f"selection {name!r}: {exc}") from exc
    tree = _compile_condition(detection["condition"], selections)
    return selections, tree


def validate(rule):
    _prepare(rule)


def match(rule, event):
    selections, tree = _prepare(rule)
    return _eval(tree, selections, event)


def _validate_threshold(threshold):
    if not isinstance(threshold, dict):
        raise RuleError("threshold must be a dict")
    count = threshold.get("count")
    if not isinstance(count, int) or isinstance(count, bool) or count < 1:
        raise RuleError("threshold count must be a positive integer")
    seconds = threshold.get("seconds")
    if seconds is not None and (
        not isinstance(seconds, (int, float)) or isinstance(seconds, bool) or seconds < 0
    ):
        raise RuleError("threshold seconds must be a non-negative number")
    key_field = threshold.get("by")
    if key_field is not None and not isinstance(key_field, str):
        raise RuleError("threshold by must be a field name")


def run(rule, events):
    selections, tree = _prepare(rule)
    threshold = rule.get("threshold")
    title = rule.get("title")
    alerts = []
    if threshold is None:
        for event in events:
            if _eval(tree, selections, event):
                alerts.append({"title": title, "ts": event["ts"]})
        return alerts
    _validate_threshold(threshold)
    count = threshold["count"]
    seconds = threshold.get("seconds")
    key_field = threshold.get("by")
    groups = {}
    for event in events:
        if not _eval(tree, selections, event):
            continue
        key = event.get(key_field)
        if key is None:
            continue
        hits = groups.get(key)
        if hits is None:
            hits = groups[key] = []
        ts = event["ts"]
        hits.append(ts)
        if len(hits) >= count and (seconds is None or ts - hits[-count] <= seconds):
            alerts.append({"title": title, "ts": ts, "key": key})
            hits.clear()
        elif seconds is not None:
            while hits and ts - hits[0] > seconds:
                hits.pop(0)
    return alerts
