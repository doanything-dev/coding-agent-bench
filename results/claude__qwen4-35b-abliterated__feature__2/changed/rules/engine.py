import fnmatch
from collections import deque

from .errors import RuleError
from .selection import matches, validate_selection

# Tokenizer/parser for condition expressions.
# Grammar (precedence: not > and > or; parentheses group):
#   expr   := term ("or" term)*
#   term   := factor ("and" factor)*
#   factor := "not" factor | atom | "(" expr ")"
#   atom   := NAME | NUMBER "of" PATTERN | "all" "of" PATTERN
# where PATTERN is "them" or a glob like "sel_*".


def _tokenize(condition):
    if not isinstance(condition, str):
        raise RuleError("condition must be a string: %r" % (condition,))
    tokens = []
    i = 0
    n = len(condition)
    while i < n:
        c = condition[i]
        if c.isspace():
            i += 1
        elif c in "()":
            tokens.append(c)
            i += 1
        else:
            j = i
            while j < n and not condition[j].isspace() and condition[j] not in "()":
                j += 1
            tokens.append(condition[i:j])
            i = j
    return tokens


class _Parser:
    def __init__(self, tokens, names):
        self.tokens = tokens
        self.pos = 0
        self.names = names

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        tok = self.peek()
        if tok is None:
            raise RuleError("unexpected end of condition")
        self.pos += 1
        return tok

    def is_op(self, name):
        tok = self.peek()
        return tok is not None and tok.lower() == name

    def parse(self):
        if not self.tokens:
            raise RuleError("empty condition")
        node = self.parse_or()
        if self.pos != len(self.tokens):
            raise RuleError("syntax error: unexpected token %r"
                            % self.tokens[self.pos])
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.is_op("or"):
            self.take()
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.is_op("and"):
            self.take()
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self):
        if self.is_op("not"):
            self.take()
            return ("not", self.parse_not())
        return self.parse_atom()

    def parse_atom(self):
        tok = self.take()
        if tok == "(":
            node = self.parse_or()
            if self.take() != ")":
                raise RuleError("syntax error: expected ')'")
            return node
        if tok == ")":
            raise RuleError("syntax error: unexpected ')'")
        low = tok.lower()
        if low in ("not", "and", "or"):
            raise RuleError("syntax error: unexpected operator %r" % tok)
        if low == "all":
            if not self.is_op("of"):
                raise RuleError("syntax error: expected 'of' after 'all'")
            self.take()
            return ("all_of", self._pattern())
        if low.isdigit():
            count = int(low)
            if count < 1:
                raise RuleError("count must be a positive integer: %r" % tok)
            if not self.is_op("of"):
                raise RuleError("syntax error: expected 'of' after %r" % tok)
            self.take()
            return ("count_of", count, self._pattern())
        # Bare token: a selection name.
        self._check_name(tok)
        return ("sel", tok)

    def _pattern(self):
        tok = self.peek()
        if tok is None or tok == ")":
            raise RuleError("syntax error: expected a pattern after 'of'")
        self.take()
        if tok == "them":
            return "them"
        if tok.endswith("*"):
            if not any(fnmatch.fnmatchcase(n, tok) for n in self.names):
                raise RuleError("pattern %r matches no selection" % tok)
            return tok
        self._check_name(tok)
        return tok

    def _check_name(self, name):
        if name not in self.names:
            raise RuleError("unknown selection name: %r" % name)


def _parse_condition(condition, names):
    parser = _Parser(_tokenize(condition), names)
    return parser.parse()


def _selected_names(pattern, names):
    if pattern == "them":
        return list(names)
    if pattern.endswith("*"):
        selected = [n for n in names if fnmatch.fnmatchcase(n, pattern)]
        if not selected:
            raise RuleError("pattern %r matches no selection" % pattern)
        return selected
    if pattern not in names:
        raise RuleError("unknown selection name: %r" % pattern)
    return [pattern]


def _eval(node, detection, event):
    kind = node[0]
    if kind == "sel":
        return matches(detection[node[1]], event)
    if kind == "not":
        return not _eval(node[1], detection, event)
    if kind == "and":
        return _eval(node[1], detection, event) and _eval(node[2], detection, event)
    if kind == "or":
        return _eval(node[1], detection, event) or _eval(node[2], detection, event)
    if kind == "count_of":
        count, pattern = node[1], node[2]
        names = [n for n in detection if n != "condition"]
        hits = sum(1 for n in _selected_names(pattern, names)
                   if matches(detection[n], event))
        return hits >= count
    # all_of
    pattern = node[1]
    names = [n for n in detection if n != "condition"]
    return all(matches(detection[n], event) for n in _selected_names(pattern, names))


def validate(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")
    names = [key for key in detection if key != "condition"]
    for name in names:
        validate_selection(detection[name])
    _parse_condition(detection["condition"], set(names))


def match(rule, event):
    validate(rule)
    detection = rule["detection"]
    names = [key for key in detection if key != "condition"]
    node = _parse_condition(detection["condition"], set(names))
    return _eval(node, detection, event)


def run(rule, events):
    validate(rule)
    detection = rule["detection"]
    names = [key for key in detection if key != "condition"]
    node = _parse_condition(detection["condition"], set(names))
    title = rule["title"]
    threshold = rule.get("threshold")

    alerts = []
    if not threshold:
        for event in events:
            if _eval(node, detection, event):
                alerts.append({"title": title, "ts": event["ts"]})
        return alerts

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]
    groups = {}
    for event in events:
        if not _eval(node, detection, event):
            continue
        if by not in event or event[by] is None:
            continue
        key = event[by]
        window = groups.setdefault(key, deque())
        window.append(event["ts"])
        while window and event["ts"] - window[0] > seconds:
            window.popleft()
        if len(window) >= count:
            alerts.append({"title": title, "ts": event["ts"], "key": key})
            window.clear()
    return alerts