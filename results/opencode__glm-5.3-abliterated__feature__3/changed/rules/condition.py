"""Condition parsing and evaluation for the rule engine."""

import re

from .errors import RuleError
from .selection import matches

_TOKEN = re.compile(r"\d+|[A-Za-z_][A-Za-z0-9_]*\*?")
_RESERVED = {"and", "or", "not", "of"}


def _tokenize(text):
    tokens = []
    i, n = 0, len(text)
    while i < n:
        char = text[i]
        if char.isspace():
            i += 1
            continue
        if char in "()":
            tokens.append(("paren", char))
            i += 1
            continue
        match = _TOKEN.match(text, i)
        if not match:
            raise RuleError("invalid condition: {!r}".format(text))
        token = match.group(0)
        if token.isdigit():
            tokens.append(("num", int(token)))
        else:
            tokens.append(("word", token))
        i = match.end()
    return tokens


class _Parser:
    def __init__(self, text):
        self.text = text
        self.tokens = _tokenize(text)
        self.pos = 0

    def _peek(self):
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return (None, None)

    def _next(self):
        token = self._peek()
        self.pos += 1
        return token

    def _expect(self, kind, value=None):
        token_kind, token_value = self._next()
        if token_kind != kind or (value is not None and token_value != value):
            raise RuleError("invalid condition: {!r}".format(self.text))
        return token_value

    def parse(self):
        node = self._or()
        if self.pos != len(self.tokens):
            raise RuleError("invalid condition: {!r}".format(self.text))
        return node

    def _or(self):
        node = self._and()
        while self._peek() == ("word", "or") or (
            self._peek()[0] == "word" and self._peek()[1].lower() == "or"
        ):
            self._next()
            node = ("or", node, self._and())
        return node

    def _and(self):
        node = self._not()
        while self._peek()[0] == "word" and self._peek()[1].lower() == "and":
            self._next()
            node = ("and", node, self._not())
        return node

    def _not(self):
        if self._peek()[0] == "word" and self._peek()[1].lower() == "not":
            self._next()
            return ("not", self._not())
        return self._atom()

    def _atom(self):
        kind, value = self._next()
        if kind == "paren" and value == "(":
            node = self._or()
            closing = self._next()
            if closing != ("paren", ")"):
                raise RuleError("invalid condition: {!r}".format(self.text))
            return node
        if kind == "num":
            if value < 1:
                raise RuleError("invalid condition: {!r}".format(self.text))
            self._expect_word_of()
            pattern = self._expect("word")
            return ("of", value, pattern)
        if kind == "word":
            if value.lower() in _RESERVED:
                raise RuleError("invalid condition: {!r}".format(self.text))
            if value.lower() == "all":
                self._expect_word_of()
                pattern = self._expect("word")
                return ("of", "all", pattern)
            return ("name", value)
        raise RuleError("invalid condition: {!r}".format(self.text))

    def _expect_word_of(self):
        kind, value = self._next()
        if kind != "word" or value.lower() != "of":
            raise RuleError("invalid condition: {!r}".format(self.text))


def parse(condition):
    """Parse a condition string into an AST."""
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    return _Parser(condition).parse()


def _pattern_names(pattern, names):
    if pattern == "them":
        return list(names)
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        return [name for name in names if name.startswith(prefix)]
    return [name for name in names if name == pattern]


def check(node, detection):
    """Statically validate a parsed condition against the detection."""
    kind = node[0]
    if kind in ("not",):
        check(node[1], detection)
    elif kind in ("and", "or"):
        check(node[1], detection)
        check(node[2], detection)
    elif kind == "name":
        if node[1] not in detection:
            raise RuleError("unknown selection: {!r}".format(node[1]))
    elif kind == "of":
        _, count, pattern = node
        if not _pattern_names(pattern, [k for k in detection if k != "condition"]):
            raise RuleError("pattern matches no selection: {!r}".format(pattern))
        if count != "all" and count < 1:
            raise RuleError("invalid condition count: {!r}".format(count))


def evaluate(node, detection, event):
    kind = node[0]
    if kind == "not":
        return not evaluate(node[1], detection, event)
    if kind == "and":
        return evaluate(node[1], detection, event) and evaluate(
            node[2], detection, event
        )
    if kind == "or":
        return evaluate(node[1], detection, event) or evaluate(
            node[2], detection, event
        )
    if kind == "name":
        return matches(detection[node[1]], event)
    if kind == "of":
        _, count, pattern = node
        names = _pattern_names(pattern, [k for k in detection if k != "condition"])
        if not names:
            raise RuleError("pattern matches no selection: {!r}".format(pattern))
        hit = sum(1 for name in names if matches(detection[name], event))
        if count == "all":
            return hit == len(names)
        return hit >= count
    raise RuleError("invalid condition node: {!r}".format(node))
