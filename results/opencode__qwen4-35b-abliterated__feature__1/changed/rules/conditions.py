"""Condition parsing and evaluation (SPEC.md section "Conditions").

Grammar (operators are case-insensitive, selection names are
case-sensitive)::

    expr   := and_expr ("or" and_expr)*
    and    := not_expr ("and" not_expr)*
    not    := "not" not | atom
    atom   := "(" expr ")" | "not" handled above | selection
            | NUMBER "of" PATTERN | "all" "of" PATTERN
    PATTERN:= "them" | name ending in "*"
"""

import re
from fnmatch import fnmatchcase

from .errors import RuleError
from .selection import matches as selection_matches

_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


def tokenize(text):
    if not isinstance(text, str):
        raise RuleError("condition must be a string")
    return _TOKEN_RE.findall(text)


def parse(text):
    """Parse a condition string into an AST tuple. Raises RuleError."""
    return _Parser(text).parse()


def _check_pattern(pattern):
    if pattern.lower() != "them" and not pattern.endswith("*"):
        raise RuleError(f"invalid pattern {pattern!r} in condition")


def pattern_names(pattern, names):
    """Selection names matched by PATTERN (``them`` or a trailing-``*`` glob)."""
    if pattern.lower() == "them":
        return list(names)
    return [name for name in names if fnmatchcase(name, pattern)]


class _Parser:
    def __init__(self, text):
        self.tokens = tokenize(text)
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def peek_is(self, keyword):
        tok = self.peek()
        return tok is not None and tok.lower() == keyword

    def advance(self):
        tok = self.peek()
        if tok is None:
            raise RuleError("unexpected end of condition")
        self.pos += 1
        return tok

    def parse(self):
        node = self._or()
        tok = self.peek()
        if tok is not None:
            raise RuleError(f"unexpected token {tok!r} in condition")
        return node

    def _or(self):
        node = self._and()
        while self.peek_is("or"):
            self.advance()
            node = ("or", node, self._and())
        return node

    def _and(self):
        node = self._not()
        while self.peek_is("and"):
            self.advance()
            node = ("and", node, self._not())
        return node

    def _not(self):
        if self.peek_is("not"):
            self.advance()
            return ("not", self._not())
        return self._atom()

    def _atom(self):
        tok = self.advance()
        if tok == "(":
            node = self._or()
            if self.peek() != ")":
                raise RuleError("expected ')' in condition")
            self.advance()
            return node
        if tok == ")":
            raise RuleError("unexpected ')' in condition")
        if tok.isdigit() and self.peek_is("of"):
            self.advance()  # 'of'
            pattern = self.advance()
            _check_pattern(pattern)
            return ("count", int(tok), pattern)
        if tok.lower() == "all" and self.peek_is("of"):
            self.advance()  # 'of'
            pattern = self.advance()
            _check_pattern(pattern)
            return ("count", None, pattern)
        return ("sel", tok)


def validate_refs(node, selections):
    """Raise RuleError if the condition references unknown selections or a
    pattern that matches no selection."""
    kind = node[0]
    if kind in ("and", "or"):
        validate_refs(node[1], selections)
        validate_refs(node[2], selections)
    elif kind == "not":
        validate_refs(node[1], selections)
    elif kind == "sel":
        if node[1] not in selections:
            raise RuleError(f"unknown selection {node[1]!r} in condition")
    elif kind == "count":
        pattern = node[2]
        if not pattern_names(pattern, selections):
            raise RuleError(f"pattern {pattern!r} matches no selection")
    else:
        raise RuleError(f"invalid condition node {node!r}")


def evaluate(node, event, selections):
    """Evaluate a parsed condition AST against ``event``."""
    kind = node[0]
    if kind == "and":
        return evaluate(node[1], event, selections) and evaluate(node[2], event, selections)
    if kind == "or":
        return evaluate(node[1], event, selections) or evaluate(node[2], event, selections)
    if kind == "not":
        return not evaluate(node[1], event, selections)
    if kind == "sel":
        name = node[1]
        if name not in selections:
            raise RuleError(f"unknown selection {name!r} in condition")
        return selection_matches(selections[name], event)
    if kind == "count":
        n, pattern = node[1], node[2]
        names = pattern_names(pattern, selections)
        if not names:
            raise RuleError(f"pattern {pattern!r} matches no selection")
        matched = sum(1 for name in names if selection_matches(selections[name], event))
        if n is None:
            return matched == len(names)
        return matched >= n
    raise RuleError(f"invalid condition node {node!r}")