"""Parsing and evaluation of detection ``condition`` expressions.

Grammar (operators are case-insensitive, selection names are case-sensitive)::

    expression := term (OR term)*
    term       := factor (AND factor)*
    factor     := NOT factor | "(" expression ")" | "N of" PATTERN
    PATTERN    := "them" | NAME

``NAME`` may include a trailing ``*``.
"""

import re

from .errors import RuleError

_TOKEN_RE = re.compile(
    r"""\s*(?:
        (?P<lpar>\()
      | (?P<rpar>\))
      | (?P<number>\d+)
      | (?P<wildcard>[A-Za-z_][A-Za-z0-9_]*\*)
      | (?P<name>[A-Za-z_][A-Za-z0-9_]*)
    )
""",
    re.VERBOSE,
)


def _tokenize(text):
    tokens = []
    position = 0
    length = len(text)
    while position < length:
        if text[position].isspace():
            position += 1
            continue
        match = _TOKEN_RE.match(text, position)
        if match is None:
            raise RuleError("invalid condition syntax at: %r" % (text[position:],))
        position = match.end()
        if match.group("wildcard") is not None:
            tokens.append(("wildcard", match.group("wildcard")))
        elif match.group("name") is not None:
            tokens.append(("name", match.group("name")))
        elif match.group("number") is not None:
            tokens.append(("number", int(match.group("number"))))
        elif match.group("lpar") is not None:
            tokens.append(("lpar", "("))
        else:
            tokens.append(("rpar", ")"))
    return tokens


class _Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.position = 0

    def _peek(self):
        if self.position < len(self.tokens):
            return self.tokens[self.position]
        return ("eof", None)

    def _next(self):
        token = self._peek()
        self.position += 1
        return token

    def parse(self):
        node = self._expression()
        if self._peek()[0] != "eof":
            raise RuleError("unexpected token in condition: %r" % (self._peek()[1],))
        return node

    def _expression(self):
        node = self._term()
        while True:
            kind, value = self._peek()
            if kind == "name" and value.lower() == "or":
                self._next()
                node = ("or", node, self._term())
            else:
                return node

    def _term(self):
        node = self._factor()
        while True:
            kind, value = self._peek()
            if kind == "name" and value.lower() == "and":
                self._next()
                node = ("and", node, self._factor())
            else:
                return node

    def _factor(self):
        kind, value = self._peek()
        if kind == "name" and value.lower() == "not":
            self._next()
            return ("not", self._factor())
        if kind == "lpar":
            self._next()
            node = self._expression()
            if self._next()[0] != "rpar":
                raise RuleError("missing closing parenthesis in condition")
            return node
        if kind == "number":
            self._next()
            if value < 1:
                raise RuleError("count in condition must be positive")
            return self._of(number=value)
        if kind == "name" and value.lower() == "all":
            self._next()
            return self._of(keyword="all")
        if kind == "name" and value.lower() == "one":
            self._next()
            return self._of(keyword="one")
        if kind in ("name", "wildcard"):
            self._next()
            return ("select", value)
        raise RuleError("invalid condition syntax at: %r" % (value,))

    def _of(self, number=None, keyword=None):
        kind, value = self._next()
        if kind != "name" or value.lower() != "of":
            raise RuleError("expected 'of' in condition")
        kind, pattern = self._next()
        if kind not in ("name", "wildcard"):
            raise RuleError("expected a selection pattern after 'of'")
        if keyword == "all":
            count = None
        elif keyword == "one":
            count = 1
        else:
            count = number
        return ("of", count, pattern)


def parse(condition):
    """Parse a condition expression into an AST."""
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    tokens = _tokenize(condition)
    if not tokens:
        raise RuleError("condition must not be empty")
    return _Parser(tokens).parse()


def _select_names(names, pattern):
    """Selection names matching a ``1 of``/``all of`` pattern."""
    if pattern.lower() == "them":
        return list(names)
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        return [name for name in names if name.startswith(prefix)]
    return [name for name in names if name == pattern]


def _compile_node(node, selections):
    kind = node[0]
    if kind in ("and", "or"):
        left = _compile_node(node[1], selections)
        right = _compile_node(node[2], selections)
        if kind == "and":
            return lambda event: left(event) and right(event)
        return lambda event: left(event) or right(event)
    if kind == "not":
        inner = _compile_node(node[1], selections)
        return lambda event: not inner(event)
    if kind == "select":
        name = node[1]
        if name not in selections:
            raise RuleError("unknown selection: %s" % (name,))
        matcher = selections[name]
        return lambda event: matcher(event)
    # ("of", count, pattern)
    count, pattern = node[1], node[2]
    names = _select_names(selections, pattern)
    if not names:
        raise RuleError("condition pattern matches no selection: %s" % (pattern,))
    matchers = [_compile_node(("select", name), selections) for name in names]
    if count is None:  # all of
        return lambda event: all(matcher(event) for matcher in matchers)
    if count == 1:  # 1 of: at least one
        return lambda event: any(matcher(event) for matcher in matchers)
    return lambda event: (
        sum(1 for matcher in matchers if matcher(event)) >= count
    )


def compile_condition(condition, selections):
    """Compile a condition over the given selection name -> predicate map."""
    node = parse(condition)
    return _compile_node(node, selections)
