"""Condition expression parsing.

Grammar (operators are case-insensitive, ``not`` binds tightest, then
``and``, then ``or``)::

    expr    := or_expr
    or_expr := and_expr ('or' and_expr)*
    and_expr:= not_expr ('and' not_expr)*
    not_expr:= 'not' not_expr | atom
    atom    := '(' expr ')' | quantified | NAME
    quantified := INT 'of' PATTERN | 'all' 'of' PATTERN

``PATTERN`` is ``them`` (every selection) or a selection name, usually
with a trailing ``*`` wildcard.  See SPEC.md items 7-8.
"""

import re

from .errors import RuleError

_NAME_RE = re.compile(r"[A-Za-z0-9_]+\*?")


def _tokenize(text):
    tokens = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch in "()":
            tokens.append(("paren", ch))
            i += 1
            continue
        match = _NAME_RE.match(text, i)
        if match:
            word = match.group(0)
            # A run of digits is a count; anything else is a name/pattern.
            kind = "int" if word.isdigit() else "name"
            tokens.append((kind, word))
            i = match.end()
            continue
        raise RuleError("invalid condition syntax near %r" % (ch,))
    return tokens


class _Parser:
    def __init__(self, tokens, selections):
        self.tokens = tokens
        self.selections = selections
        self.pos = 0
        self._saw_all = False

    def _peek(self):
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def _next(self, what="a token"):
        token = self._peek()
        if token is None:
            raise RuleError("invalid condition syntax: expected %s" % (what,))
        self.pos += 1
        return token

    def parse(self):
        node = self._or()
        if self.pos != len(self.tokens):
            raise RuleError(
                "invalid condition syntax near %r" % (self.tokens[self.pos][1],)
            )
        return node

    def _or(self):
        nodes = [self._and()]
        while self._keyword("or"):
            nodes.append(self._and())
        return nodes[0] if len(nodes) == 1 else ("or", nodes)

    def _and(self):
        nodes = [self._not()]
        while self._keyword("and"):
            nodes.append(self._not())
        return nodes[0] if len(nodes) == 1 else ("and", nodes)

    def _keyword(self, word):
        token = self._peek()
        if token is not None and token[0] == "name" and token[1].lower() == word:
            self.pos += 1
            return True
        return False

    def _not(self):
        token = self._peek()
        if token is not None and token[0] == "name" and token[1].lower() == "not":
            self.pos += 1
            return ("not", self._not())
        return self._atom()

    def _atom(self):
        kind, value = self._next("an expression")
        if kind == "paren":
            if value == "(":
                node = self._or()
                self._expect_close()
                return node
            raise RuleError("invalid condition syntax: unexpected ')'")
        if kind == "int":
            return self._quantified(int(value))
        # A bare name: operator keyword used as a value, or a selection.
        if value.lower() in ("and", "or", "of"):
            raise RuleError("invalid condition syntax: unexpected %r" % (value,))
        if value.lower() == "not":
            raise RuleError("invalid condition syntax: unexpected 'not'")
        if value.lower() == "all" and self._peek_is_of():
            self._saw_all = True
            try:
                return self._quantified(1)
            finally:
                self._saw_all = False
        if self._peek_is_of():
            return self._quantified(1)
        return self._selection(value)

    def _peek_is_of(self):
        token = self._peek()
        return token is not None and token[0] == "name" and token[1].lower() == "of"

    def _expect_close(self):
        kind, value = self._next("')'")
        if kind != "paren" or value != ")":
            raise RuleError("invalid condition syntax: expected ')'")

    def _quantified(self, count):
        # _saw_all marks the 'all of' form; 'of' and the pattern follow.
        kind, value = self._next("'of'")
        if kind != "name" or value.lower() != "of":
            raise RuleError("invalid condition syntax: expected 'of'")
        pattern = self._next("a selection pattern")[1]
        if pattern[0].isdigit():
            raise RuleError("invalid condition syntax: bad pattern %r" % (pattern,))
        found = _resolve_pattern(pattern, self.selections)
        if self._saw_all:
            count = len(found)
        elif count < 1:
            raise RuleError("invalid condition syntax: count must be positive")
        return ("of", count, tuple(found))

    def _selection(self, name):
        if name not in self.selections:
            raise RuleError("unknown selection name %r" % (name,))
        return ("sel", name)


def _resolve_pattern(pattern, selections):
    if pattern.lower() == "them":
        found = list(selections)
    elif pattern.endswith("*"):
        prefix = pattern[:-1]
        found = [name for name in selections if name.startswith(prefix)]
    elif pattern in selections:
        found = [pattern]
    else:
        raise RuleError("unknown selection name %r" % (pattern,))
    if not found:
        raise RuleError("pattern %r matches no selection" % (pattern,))
    return tuple(found)


def parse_condition(text, selections):
    """Parse ``text`` into an evaluable tree, resolving selection names.

    ``selections`` maps selection name to its compiled form; only its keys
    are needed here.  Raises :class:`RuleError` on syntax errors, unknown
    selection names and patterns that match no selection.
    """
    if not isinstance(text, str):
        raise RuleError("condition must be a string")
    parser = _Parser(_tokenize(text), selections)
    return parser.parse()
