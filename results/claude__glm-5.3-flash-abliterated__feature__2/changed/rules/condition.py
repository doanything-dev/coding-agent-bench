"""Condition language: parsing, validation and evaluation.

Grammar (operators case-insensitive, selection names case-sensitive)::

    expr    := term ("or" term)*
    term    := factor ("and" factor)*
    factor  := "not" factor | "(" expr ")" | quantifier | name
    quantifier := ("all" | number) "of" pattern

``pattern`` is ``them`` (every selection) or a selection name with a
trailing ``*`` (name prefix).
"""

import re

from .errors import RuleError

_KEYWORDS = frozenset({"and", "or", "not", "of", "all"})
_NUM_RE = re.compile(r"\d+")
# A selection reference: an identifier, optionally with a trailing "*".
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\*?")


def _tokenize(text):
    tokens = []
    pos = 0
    end = len(text)
    while pos < end:
        ch = text[pos]
        if ch.isspace():
            pos += 1
            continue
        if ch in "()":
            tokens.append((ch, ch))
            pos += 1
            continue
        num = _NUM_RE.match(text, pos)
        if num:
            tokens.append(("num", int(num.group())))
            pos = num.end()
            continue
        name = _NAME_RE.match(text, pos)
        if name:
            word = name.group()
            lowered = word.lower()
            if lowered in _KEYWORDS:
                tokens.append((lowered, lowered))
            else:
                kind = "pattern" if word.endswith("*") else "name"
                tokens.append((kind, word))
            pos = name.end()
            continue
        raise RuleError(
            "condition syntax error near {0!r}".format(text[pos:pos + 10])
        )
    tokens.append(("end", ""))
    return tokens


class _Parser:
    def __init__(self, tokens):
        self._tokens = tokens
        self._pos = 0

    def _peek(self):
        return self._tokens[self._pos]

    def _next(self):
        token = self._tokens[self._pos]
        self._pos += 1
        return token

    def parse(self):
        node = self._expr()
        kind, value = self._peek()
        if kind != "end":
            raise RuleError(
                "condition syntax error near {0!r}".format(value)
            )
        return node

    def _expr(self):
        node = self._term()
        while self._peek()[0] == "or":
            self._next()
            node = ("or", node, self._term())
        return node

    def _term(self):
        node = self._factor()
        while self._peek()[0] == "and":
            self._next()
            node = ("and", node, self._factor())
        return node

    def _factor(self):
        kind = self._peek()[0]
        if kind == "not":
            self._next()
            return ("not", self._factor())
        if kind == "(":
            self._next()
            node = self._expr()
            if self._next()[0] != ")":
                raise RuleError("condition syntax error: expected ')'")
            return node
        if kind in ("num", "all"):
            return self._quantifier()
        if kind == "name":
            return ("sel", self._next()[1])
        raise RuleError("condition syntax error near {0!r}".format(self._peek()[1]))

    def _quantifier(self):
        kind, value = self._next()
        # "all of X" is "N of X" for however many selections X matches; the
        # count is fixed up at evaluation time, once the pattern is known.
        count = None if kind == "all" else value
        if kind == "num" and count < 1:
            raise RuleError("quantifier must be a positive integer, got {0}".format(count))
        if self._next()[0] != "of":
            raise RuleError("condition syntax error: expected 'of'")
        pkind, pattern = self._next()
        if pkind not in ("name", "pattern"):
            raise RuleError("condition syntax error: expected a selection pattern")
        return ("of", count, pattern)


def parse(text):
    """Parse a condition string into an AST. Raises RuleError."""
    if not isinstance(text, str):
        raise RuleError("condition must be a string")
    return _Parser(_tokenize(text)).parse()


def resolve_pattern(pattern, names):
    """Selection names a pattern refers to. Empty result means an error."""
    if pattern in names:
        return [pattern]
    if pattern.lower() == "them":
        return sorted(names)
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        return sorted(name for name in names if name.startswith(prefix))
    return []


def check_names(node, names):
    """Raise RuleError for unknown selection references in a parsed AST."""
    kind = node[0]
    if kind == "sel":
        if node[1] not in names:
            raise RuleError("unknown selection {0!r}".format(node[1]))
    elif kind == "of":
        _, count, pattern = node
        if not resolve_pattern(pattern, names):
            raise RuleError(
                "condition pattern {0!r} matches no selection".format(pattern)
            )
    else:
        for child in node[1:]:
            check_names(child, names)


def evaluate(node, results):
    """Evaluate an AST against a ``{selection name: bool}`` mapping."""
    kind = node[0]
    if kind == "sel":
        return results[node[1]]
    if kind == "not":
        return not evaluate(node[1], results)
    if kind == "and":
        return evaluate(node[1], results) and evaluate(node[2], results)
    if kind == "or":
        return evaluate(node[1], results) or evaluate(node[2], results)
    _, count, pattern = node
    matched = resolve_pattern(pattern, results)
    if not matched:
        raise RuleError(
            "condition pattern {0!r} matches no selection".format(pattern)
        )
    if count is None:  # "all of ..."
        return all(results[name] for name in matched)
    hits = sum(1 for name in matched if results[name])
    return hits >= count
