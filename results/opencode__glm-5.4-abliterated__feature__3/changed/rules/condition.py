"""Condition parsing and evaluation.

Grammar::

    or_expr  := and_expr ("or" and_expr)*
    and_expr := not_expr ("and" not_expr)*
    not_expr := "not" not_expr | atom
    atom     := "(" or_expr ")" | NAME | (NUMBER | "all") "of" PATTERN

Operators are case-insensitive, selection names are case-sensitive.
"""

import re

from .errors import RuleError

_TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")

_KEYWORDS = ("not", "and", "or", "of", "all", "them")


def _tokenize(condition):
    tokens = []
    position = 0
    while position < len(condition):
        match = _TOKEN.match(condition, position)
        if match is None:
            # Only possible for trailing whitespace.
            break
        tokens.append(match.group(1))
        position = match.end()
    if position < len(condition) and condition[position:].strip():
        raise RuleError("syntax error in condition %r" % (condition,))
    return tokens


def _pattern_names(pattern, names):
    """Resolve `them` or a trailing-`*` name to the selections it covers."""
    if pattern.lower() == "them":
        matched = list(names)
        if not matched:
            raise RuleError("pattern %r matches no selection" % (pattern,))
        return matched
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        matched = [name for name in names if name.startswith(prefix)]
        if not matched:
            raise RuleError("pattern %r matches no selection" % (pattern,))
        return matched
    raise RuleError("invalid pattern %r in condition" % (pattern,))


class _Parser:
    def __init__(self, tokens, names):
        self.tokens = tokens
        self.names = names
        self.index = 0

    # -- token helpers ------------------------------------------------
    def peek(self):
        if self.index < len(self.tokens):
            return self.tokens[self.index]
        return None

    def advance(self):
        token = self.peek()
        if token is not None:
            self.index += 1
        return token

    def expect_word(self, word):
        token = self.advance()
        if token is None or token.lower() != word:
            raise RuleError("expected %r in condition" % (word,))

    # -- grammar ------------------------------------------------------
    def parse(self):
        if not self.tokens:
            raise RuleError("empty condition")
        tree = self.or_expr()
        if self.peek() is not None:
            raise RuleError("unexpected %r in condition" % (self.peek(),))
        return tree

    def or_expr(self):
        nodes = [self.and_expr()]
        while self.peek() is not None and self.peek().lower() == "or":
            self.advance()
            nodes.append(self.and_expr())
        return nodes[0] if len(nodes) == 1 else ("or", nodes)

    def and_expr(self):
        nodes = [self.not_expr()]
        while self.peek() is not None and self.peek().lower() == "and":
            self.advance()
            nodes.append(self.not_expr())
        return nodes[0] if len(nodes) == 1 else ("and", nodes)

    def not_expr(self):
        if self.peek() is not None and self.peek().lower() == "not":
            self.advance()
            return ("not", self.not_expr())
        return self.atom()

    def atom(self):
        token = self.advance()
        if token is None:
            raise RuleError("unexpected end of condition")
        if token == "(":
            tree = self.or_expr()
            if self.advance() != ")":
                raise RuleError("missing closing parenthesis in condition")
            return tree
        if token == ")":
            raise RuleError("unexpected %r in condition" % (token,))
        keyword = token.lower()
        if keyword == "all" or token.isdigit():
            if keyword == "all":
                count = None
            else:
                count = int(token)
                if count < 1:
                    raise RuleError("invalid count %r in condition" % (token,))
            self.expect_word("of")
            pattern = self.advance()
            if pattern is None or pattern in ("(", ")"):
                raise RuleError("missing pattern after 'of' in condition")
            names = _pattern_names(pattern, self.names)
            return ("count", count if count is not None else len(names), names)
        if keyword in ("not", "and", "or", "of", "them"):
            raise RuleError("unexpected %r in condition" % (token,))
        if token not in self.names:
            raise RuleError("unknown selection %r in condition" % (token,))
        return ("sel", token)


def parse(condition, names):
    """Compile a condition string into an evaluable tree."""
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    return _Parser(_tokenize(condition), list(names)).parse()


def evaluate(tree, results):
    kind = tree[0]
    if kind == "sel":
        return results[tree[1]]
    if kind == "not":
        return not evaluate(tree[1], results)
    if kind == "and":
        return all(evaluate(node, results) for node in tree[1])
    if kind == "or":
        return any(evaluate(node, results) for node in tree[1])
    # kind == "count"
    _, count, names = tree
    return sum(1 for name in names if results[name]) >= count
