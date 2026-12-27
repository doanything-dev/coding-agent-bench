"""Parsing and evaluating ``condition`` strings.

Grammar::

    or_expr    := and_expr ("or" and_expr)*
    and_expr   := not_expr ("and" not_expr)*
    not_expr   := "not" not_expr | atom
    atom       := "(" or_expr ")" | count "of" pattern | name
    count      := positive integer | "all"
    pattern    := "them" | name ending in "*"
"""

import re

from .errors import RuleError

_TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")
_COUNT = re.compile(r"[0-9]+")


def _tokenize(condition):
    tokens = []
    pos = 0
    while pos < len(condition):
        match = _TOKEN.match(condition, pos)
        if match is None:  # only whitespace left
            break
        tokens.append(match.group(1))
        pos = match.end()
    if condition[pos:].strip():
        raise RuleError("invalid condition %r" % (condition,))
    return tokens


class _Parser:
    def __init__(self, tokens, names):
        self.tokens = tokens
        self.names = names  # all selection names
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        token = self.peek()
        self.pos += 1
        return token

    def parse(self):
        node = self.or_expr()
        if self.peek() is not None:
            raise RuleError("unexpected token %r in condition" % (self.peek(),))
        return node

    def or_expr(self):
        node = self.and_expr()
        while self._keyword("or"):
            node = ("or", node, self.and_expr())
        return node

    def and_expr(self):
        node = self.not_expr()
        while self._keyword("and"):
            node = ("and", node, self.not_expr())
        return node

    def not_expr(self):
        if self._keyword("not"):
            return ("not", self.not_expr())
        return self.atom()

    def _keyword(self, word):
        token = self.peek()
        if token is not None and token.lower() == word:
            self.pos += 1
            return True
        return False

    def atom(self):
        token = self.take()
        if token is None:
            raise RuleError("unexpected end of condition")
        if token == "(":
            node = self.or_expr()
            if self.take() != ")":
                raise RuleError("missing closing parenthesis in condition")
            return node
        if token == ")":
            raise RuleError("unexpected %r in condition" % (token,))
        lower = token.lower()
        if _COUNT.fullmatch(token) or lower == "all":
            return self.of_expr(token)
        if token not in self.names:
            raise RuleError("unknown selection %r in condition" % (token,))
        return ("sel", token)

    def of_expr(self, token):
        count = "all" if token.lower() == "all" else int(token)
        if count != "all" and count < 1:
            raise RuleError("invalid count %r in condition" % (token,))
        if not self._keyword("of"):
            raise RuleError("expected 'of' after %r in condition" % (token,))
        pattern = self.take()
        if pattern is None or not self._is_pattern(pattern):
            raise RuleError("invalid pattern %r in condition" % (pattern,))
        return ("of", count, self._pattern_names(pattern))

    @staticmethod
    def _is_pattern(token):
        return token.lower() == "them" or token.endswith("*")

    def _pattern_names(self, pattern):
        if pattern.lower() == "them":
            names = list(self.names)
        else:
            prefix = pattern[:-1]
            names = [name for name in self.names if name.startswith(prefix)]
        if not names:
            raise RuleError("pattern %r matches no selection" % (pattern,))
        return frozenset(names)


def parse(condition, names):
    """Parse a condition string into an expression tree."""
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    return _Parser(_tokenize(condition), names).parse()


def evaluate(node, results):
    """Evaluate an expression tree against ``{selection name: bool}``."""
    kind = node[0]
    if kind == "sel":
        return results[node[1]]
    if kind == "not":
        return not evaluate(node[1], results)
    if kind == "and":
        return evaluate(node[1], results) and evaluate(node[2], results)
    if kind == "or":
        return evaluate(node[1], results) or evaluate(node[2], results)
    if kind == "of":
        count, pattern_names = node[1], node[2]
        matched = sum(1 for name in pattern_names if results[name])
        if count == "all":
            return matched == len(pattern_names)
        return matched >= count
    raise RuleError("invalid condition node %r" % (node,))  # pragma: no cover
