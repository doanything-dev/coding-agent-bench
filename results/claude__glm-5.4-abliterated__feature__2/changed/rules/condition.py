"""Parsing and evaluating the ``condition`` of a detection (SPEC.md, rules 7-9)."""
import re

from .errors import RuleError

_TOKEN = re.compile(r"\(|\)|[^\s()]+")
_ALL = "them"


def _tokenize(condition):
    if not isinstance(condition, str):
        raise RuleError(f"condition {condition!r} is not a string")
    tokens = _TOKEN.findall(condition)
    if not tokens:
        raise RuleError("empty condition")
    return tokens


def _quantified(tokens, position):
    """Return (N, pattern, next position) if tokens[position] starts `N of PATTERN`."""
    count = tokens[position]
    if count.lower() == "all":
        number = None  # every selection the pattern matches
    elif count.isascii() and count.isdigit():
        number = int(count)
        if number < 1:
            raise RuleError("'N of' needs a positive integer N")
    else:
        return None
    if position + 2 >= len(tokens) or tokens[position + 1].lower() != "of":
        raise RuleError(f"expected 'of' after {count!r}")
    return number, tokens[position + 2], position + 3


class _Parser:
    """Recursive descent parser producing a nested list of (operator, operands)."""

    def __init__(self, tokens, selection_names):
        self.tokens = tokens
        self.selection_names = selection_names
        self.position = 0

    def peek(self):
        return self.tokens[self.position] if self.position < len(self.tokens) else None

    def take(self):
        token = self.peek()
        self.position += 1
        return token

    def parse(self):
        node = self.or_expr()
        if self.peek() is not None:
            raise RuleError(f"unexpected {self.peek()!r} in condition")
        return node

    def or_expr(self):
        operands = [self.and_expr()]
        while (self.peek() or "").lower() == "or":
            self.take()
            operands.append(self.and_expr())
        return operands[0] if len(operands) == 1 else ("or", operands)

    def and_expr(self):
        operands = [self.not_expr()]
        while (self.peek() or "").lower() == "and":
            self.take()
            operands.append(self.not_expr())
        return operands[0] if len(operands) == 1 else ("and", operands)

    def not_expr(self):
        if (self.peek() or "").lower() == "not":
            self.take()
            return ("not", self.not_expr())
        return self.atom()

    def atom(self):
        token = self.take()
        if token is None:
            raise RuleError("unexpected end of condition")
        if token == "(":
            node = self.or_expr()
            if self.take() != ")":
                raise RuleError("missing closing parenthesis")
            return node
        if token == ")":
            raise RuleError("unexpected closing parenthesis")

        quantified = _quantified(self.tokens, self.position - 1)
        if quantified is not None:
            count, pattern, self.position = quantified
            if count < 1:
                raise RuleError("'N of' needs a positive N")
            return ("of", count, pattern)
        if token.lower() in ("not", "and", "or"):
            raise RuleError(f"unexpected operator {token!r} in condition")
        return ("sel", token)

    def resolve(self, node, selections):
        """Turn the parse tree into ``test(event) -> bool``."""
        kind = node[0]
        if kind == "sel":
            name = node[1]
            if name not in selections:
                raise RuleError(f"unknown selection {name!r}")
            return selections[name]
        if kind == "not":
            inner = self.resolve(node[1], selections)
            return lambda event: not inner(event)
        if kind in ("and", "or"):
            tests = [self.resolve(operand, selections) for operand in node[1]]
            return _combine(tests, kind == "and")
        count, pattern = node[1], node[2]
        if pattern == _ALL:
            chosen = list(selections)
        elif pattern.endswith("*") and len(pattern) > 1:
            prefix = pattern[:-1]
            chosen = [name for name in selections if name.startswith(prefix)]
        elif pattern != _ALL:
            raise RuleError(f"invalid pattern {pattern!r}")
        else:
            raise RuleError(f"invalid pattern {pattern!r}")
        if not chosen:
            raise RuleError(f"pattern {pattern!r} matches no selection")
        tests = [selections[name] for name in chosen]
        if count is None or count == len(tests):
            return _combine(tests, True)
        if count == 1:
            return _combine(tests, True)
        return lambda event: _at_least(tests, count, event)


def _combine(tests, every):
    if every:
        return lambda event: all(test(event) for test in tests)
    return lambda event: any(test(event) for test in tests)


def _at_least(tests, count, event):
    hits = 0
    for test in tests:
        if test(event):
            hits += 1
            if hits >= count:
                return True
    return False


def compile_condition(condition, selections):
    """Return ``test(event) -> bool`` for the condition against named selections."""
    parser = _Parser(_tokenize(condition), selections)
    return parser.resolve(parser.parse(), selections)
