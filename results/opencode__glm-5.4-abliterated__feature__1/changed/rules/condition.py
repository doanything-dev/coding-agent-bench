"""Parsing and evaluation of the ``condition`` expression of a rule."""

import re

from .errors import RuleError

# Every character is either whitespace (skipped), a parenthesis, or part of a word.
_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")
_INT_RE = re.compile(r"[0-9]+")
_KEYWORDS = ("not", "and", "or", "of")


def tokenize(condition):
    return _TOKEN_RE.findall(condition)


class _Parser:
    """Recursive-descent parser producing a tree of tuples.

    Nodes: ("sel", name), ("not", node), ("and", l, r), ("or", l, r),
    ("quant", n, candidate_names) with ``n`` the number of candidates that
    must match (``all`` becomes the count of candidates).
    """

    def __init__(self, tokens, names):
        self.tokens = tokens
        self.names = names
        self.pos = 0

    def peek(self, ahead=0):
        index = self.pos + ahead
        return self.tokens[index] if index < len(self.tokens) else None

    def take(self):
        token = self.peek()
        self.pos += 1
        return token

    def syntax_error(self):
        found = self.peek()
        where = "end of condition" if found is None else repr(found)
        raise RuleError(f"syntax error in condition at {where}")

    def parse(self):
        if self.peek() is None:
            raise RuleError("empty condition")
        node = self.parse_or()
        if self.peek() is not None:
            self.syntax_error()
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek() is not None and self.peek().lower() == "or":
            self.take()
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.peek() is not None and self.peek().lower() == "and":
            self.take()
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self):
        if self.peek() is not None and self.peek().lower() == "not":
            self.take()
            return ("not", self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        token = self.peek()
        if token is None:
            self.syntax_error()
        if token == "(":
            self.take()
            node = self.parse_or()
            if self.peek() != ")":
                self.syntax_error()
            self.take()
            return node
        if token == ")":
            self.syntax_error()
        if _INT_RE.fullmatch(token) or (
            token.lower() == "all" and (self.peek(1) or "").lower() == "of"
        ):
            return self.parse_quantifier()
        self.take()
        if token.lower() in _KEYWORDS:
            self.pos -= 1
            self.syntax_error()
        if token not in self.names:
            raise RuleError(f"unknown selection: {token!r}")
        return ("sel", token)

    def parse_quantifier(self):
        token = self.take()
        if token.lower() == "all":
            minimum = None
        else:
            minimum = int(token)
            if minimum < 1:
                self.pos -= 1
                self.syntax_error()
        of = self.take()
        if of is None or of.lower() != "of":
            self.pos -= 1
            self.syntax_error()
        pattern = self.take()
        if pattern is None or pattern in ("(", ")") or pattern.lower() in _KEYWORDS:
            self.pos -= 1
            self.syntax_error()
        if pattern.lower() == "them":
            candidates = sorted(self.names)
        elif pattern.endswith("*"):
            prefix = pattern[:-1]
            candidates = [name for name in sorted(self.names) if name.startswith(prefix)]
        else:
            candidates = [pattern] if pattern in self.names else []
        if not candidates:
            raise RuleError(f"pattern matches no selection: {pattern!r}")
        count = len(candidates) if minimum is None else minimum
        return ("quant", count, tuple(candidates))


def parse_condition(condition, names):
    """Parse ``condition`` referring to the selection ``names``; raises RuleError."""
    return _Parser(tokenize(condition), names).parse()


def evaluate(node, matched):
    """Evaluate a parsed condition against the set of matching selection names."""
    kind = node[0]
    if kind == "sel":
        return node[1] in matched
    if kind == "not":
        return not evaluate(node[1], matched)
    if kind == "and":
        return evaluate(node[1], matched) and evaluate(node[2], matched)
    if kind == "or":
        return evaluate(node[1], matched) or evaluate(node[2], matched)
    # ("quant", n, candidates): at least n candidates match.
    _, minimum, candidates = node
    return sum(1 for name in candidates if name in matched) >= minimum
