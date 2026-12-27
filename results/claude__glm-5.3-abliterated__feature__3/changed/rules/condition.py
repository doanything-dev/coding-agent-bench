"""Condition parsing and evaluation (SPEC items 7-9).

Grammar::

    condition := or
    or        := and ("or" and)*
    and       := not ("and" not)*
    not       := "not" not | primary
    primary   := "(" condition ")"
               | (INT | "all") "of" PATTERN
               | NAME

`PATTERN` is ``them`` or a selection-name prefix ending in ``*``. Keywords
are case-insensitive; selection names are case-sensitive.
"""

import re

from .errors import RuleError

# Token kinds. Keywords (and/or/not/of/all/them) get their own kind so that a
# selection literally named e.g. "and" is still usable through `1 of` patterns.
_NAME = "NAME"
_INT = "INT"
_LPAREN = "LPAREN"
_RPAREN = "RPAREN"
_NOT = "NOT"
_AND = "AND"
_OR = "OR"
_OF = "OF"
_ALL = "ALL"
_THEM = "THEM"
_STAR = "STAR"

_KEYWORDS = {
    "not": _NOT,
    "and": _AND,
    "or": _OR,
    "of": _OF,
    "all": _ALL,
    "them": _THEM,
}


def _tokenize(text):
    tokens = []
    pos = 0
    length = len(text)
    while pos < length:
        ch = text[pos]
        if ch.isspace():
            pos += 1
            continue
        if ch == "(":
            tokens.append((_LPAREN, ch))
            pos += 1
            continue
        if ch == ")":
            tokens.append((_RPAREN, ch))
            pos += 1
            continue
        if ch == "*":
            tokens.append((_STAR, ch))
            pos += 1
            continue
        if ch.isdigit() or ch.isalpha() or ch in "_-.":
            end = pos
            while end < length and (text[end].isalnum() or text[end] in "_-."):
                end += 1
            word = text[pos:end]
            if word.isdigit():
                tokens.append((_INT, word))
            else:
                kind = _KEYWORDS.get(word.lower())
                tokens.append((kind, word) if kind else (_NAME, word))
            pos = end
            continue
        raise RuleError(f"syntax error in condition {text!r}: unexpected {ch!r}")
    return tokens


class _Parser:
    def __init__(self, tokens, selection_names):
        self.tokens = tokens
        self.pos = 0
        self.selection_names = set(selection_names)

    def _peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _advance(self):
        token = self._peek()
        if token is None:
            raise RuleError("syntax error: unexpected end of condition")
        self.pos += 1
        return token

    def _expect(self, kind):
        token = self._advance()
        if token[0] != kind:
            raise RuleError(f"syntax error: expected {kind}, got {token[1]!r}")
        return token

    def parse(self):
        if not self.tokens:
            raise RuleError("syntax error: empty condition")
        node = self._parse_or()
        if self._peek() is not None:
            raise RuleError(
                f"syntax error: unexpected token {self._peek()[1]!r} in condition"
            )
        return node

    def _parse_or(self):
        node = self._parse_and()
        while self._peek() is not None and self._peek()[0] == _OR:
            self._advance()
            node = ("or", node, self._parse_and())
        return node

    def _parse_and(self):
        node = self._parse_not()
        while self._peek() is not None and self._peek()[0] == _AND:
            self._advance()
            node = ("and", node, self._parse_not())
        return node

    def _parse_not(self):
        if self._peek() is not None and self._peek()[0] == _NOT:
            self._advance()
            return ("not", self._parse_not())
        return self._parse_primary()

    def _parse_primary(self):
        token = self._peek()
        if token is None:
            raise RuleError("syntax error: unexpected end of condition")
        kind, value = token
        if kind == _LPAREN:
            self._advance()
            node = self._parse_or()
            self._expect(_RPAREN)
            return node
        if kind == _INT:
            self._advance()
            threshold = int(value)
            if threshold <= 0:
                raise RuleError(f"{value} of ... requires a positive integer")
            self._expect(_OF)
            return self._parse_of(threshold)
        if kind == _ALL:
            nxt = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else None
            if nxt is not None and nxt[0] == _OF:
                self._advance()
                self._advance()
                return ("of", None, self._parse_pattern())
            if value in self.selection_names:
                self._advance()
                return ("sel", value)
        if kind == _THEM and value in self.selection_names:
            nxt = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else None
            if nxt is None or nxt[0] != _OF:
                self._advance()
                return ("sel", value)
        if kind == _NAME:
            self._advance()
            if value not in self.selection_names:
                raise RuleError(f"unknown selection {value!r}")
            return ("sel", value)
        raise RuleError(f"syntax error: unexpected token {value!r} in condition")

    def _parse_of(self, threshold):
        return ("of", threshold, self._parse_pattern())

    def _parse_pattern(self):
        token = self._advance()
        kind, value = token
        if kind == _THEM:
            return ("them", None)
        if kind == _NAME:
            if self._peek() is not None and self._peek()[0] == _STAR:
                self._advance()
                return ("prefix", value)
            return ("exact", value)
        raise RuleError(f"syntax error: invalid pattern {value!r} after 'of'")


def _resolve_pattern(pattern, selection_names):
    kind, value = pattern
    if kind == "them":
        matched = list(selection_names)
    elif kind == "prefix":
        matched = [name for name in selection_names if name.startswith(value)]
    else:
        matched = [name for name in selection_names if name == value]
    if not matched:
        if kind == "prefix":
            raise RuleError(f"pattern {value + '*'} matches no selection")
        raise RuleError(f"pattern {value!r} matches no selection")
    return matched


def compile_condition(text, selection_names):
    """Parse `text` and return a function(lookup) -> bool.

    `lookup(name)` reports whether the named selection matches the event.
    """
    node = _Parser(_tokenize(text), selection_names).parse()
    names = list(selection_names)
    return _compile_node(node, names)


def _compile_node(node, names):
    kind = node[0]
    if kind == "sel":
        return lambda sm, name=node[1]: bool(sm(name))
    if kind == "not":
        inner = _compile_node(node[1], names)
        return lambda sm: not inner(sm)
    if kind == "and":
        left = _compile_node(node[1], names)
        right = _compile_node(node[2], names)
        return lambda sm: left(sm) and right(sm)
    if kind == "or":
        left = _compile_node(node[1], names)
        right = _compile_node(node[2], names)
        return lambda sm: left(sm) or right(sm)
    # ("of", threshold_or_None, pattern)
    threshold, pattern = node[1], node[2]
    matched = _resolve_pattern(pattern, names)
    need = len(matched) if threshold is None else threshold
    return lambda sm, matched=matched, need=need: sum(
        1 for name in matched if sm(name)
    ) >= need
