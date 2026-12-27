"""Condition parsing and evaluation (SPEC.md rules 7-9).

Grammar (operators case-insensitive, selection names case-sensitive):

    cond   := or_expr
    or     := and_expr ('or' and_expr)*
    and    := unary ('and' unary)*
    unary  := 'not' unary | primary
    primary:= '(' cond ')' | quantifier | SELECTION_NAME
    quant  := ('1' | 'all' | positive-int) 'of' PATTERN
    PATTERN:= 'them' | GLOB with trailing '*'
"""

import fnmatch
import re

from .errors import RuleError

_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")

_OPERATORS = {"and", "or", "not", "of"}


def _tokenize(condition):
    if not isinstance(condition, str):
        raise RuleError(f"condition must be a string, got {condition!r}")
    return _TOKEN_RE.findall(condition)


class _Parser:
    def __init__(self, tokens, selection_names):
        self.tokens = tokens
        self.names = selection_names
        self.pos = 0

    def peek(self):
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def advance(self):
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def syntax_error(self, what):
        rest = " ".join(self.tokens[self.pos :]) or "<end>"
        return RuleError(f"condition syntax error near {rest!r}: {what}")

    def parse(self):
        if not self.tokens:
            raise RuleError("condition syntax error: empty condition")
        node = self.parse_or()
        if self.pos != len(self.tokens):
            raise self.syntax_error("unexpected token")
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek() is not None and self.peek().lower() == "or":
            self.advance()
            rhs = self.parse_and()
            node = ("or", node, rhs)
        return node

    def parse_and(self):
        node = self.parse_unary()
        while self.peek() is not None and self.peek().lower() == "and":
            self.advance()
            rhs = self.parse_unary()
            node = ("and", node, rhs)
        return node

    def parse_unary(self):
        if self.peek() is not None and self.peek().lower() == "not":
            self.advance()
            return ("not", self.parse_unary())
        return self.parse_primary()

    def parse_primary(self):
        tok = self.peek()
        if tok is None:
            raise self.syntax_error("expected a term")
        if tok == "(":
            self.advance()
            node = self.parse_or()
            if self.peek() != ")":
                raise self.syntax_error("expected ')'")
            self.advance()
            return node
        if tok == ")":
            raise self.syntax_error("unexpected ')'")
        # quantifier: 1 of PATTERN / all of PATTERN / N of PATTERN
        if self._is_quant_start(tok):
            return self.parse_quantifier()
        # otherwise a selection name (case-sensitive)
        self.advance()
        if tok not in self.names:
            raise RuleError(f"unknown selection name: {tok!r}")
        return ("sel", tok)

    def _is_quant_start(self, tok):
        if tok.lower() == "all":
            nxt = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else None
            return nxt is not None and nxt.lower() == "of"
        if tok.isdigit() and int(tok) > 0:
            nxt = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else None
            return nxt is not None and nxt.lower() == "of"
        return False

    def parse_quantifier(self):
        tok = self.advance()
        if tok.lower() == "all":
            kind = "all"
        else:
            kind = "at_least"
            n = int(tok)
        self.advance()  # 'of'
        pattern = self.peek()
        if pattern is None:
            raise self.syntax_error("expected a pattern after 'of'")
        self.advance()
        if pattern.lower() == "them":
            matched = sorted(self.names)
        elif pattern.endswith("*") or pattern == "*":
            matched = sorted(
                name for name in self.names if fnmatch.fnmatchcase(name, pattern)
            )
        else:
            # exact name: valid only if it is a selection
            matched = [pattern] if pattern in self.names else []
        if not matched:
            raise RuleError(
                f"pattern {pattern!r} matches no selection in {sorted(self.names)!r}"
            )
        node = ("of", kind, matched)
        if kind == "at_least":
            node = ("of_n", n, matched)
        return node


def parse_condition(condition, selection_names):
    """Parse and validate a condition against the available selection names."""
    return _Parser(_tokenize(condition), set(selection_names)).parse()


def _matches_selection(name, compiled_selections, event):
    from .selection import selection_matches

    return selection_matches(compiled_selections[name], event)


def evaluate(node, compiled_selections, event):
    kind = node[0]
    if kind == "sel":
        return _matches_selection(node[1], compiled_selections, event)
    if kind == "not":
        return not evaluate(node[1], compiled_selections, event)
    if kind == "and":
        return evaluate(node[1], compiled_selections, event) and evaluate(
            node[2], compiled_selections, event
        )
    if kind == "or":
        return evaluate(node[1], compiled_selections, event) or evaluate(
            node[2], compiled_selections, event
        )
    if kind == "of":  # all of PATTERN
        names = node[2]
        return all(_matches_selection(n, compiled_selections, event) for n in names)
    if kind == "of_n":  # N of PATTERN (at least N)
        n, names = node[1], node[2]
        hits = sum(
            1 for name in names if _matches_selection(name, compiled_selections, event)
        )
        return hits >= n
    raise AssertionError(f"unhandled condition node: {node!r}")