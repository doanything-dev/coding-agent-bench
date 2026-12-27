"""The condition language.

Operators ``not``, ``and`` and ``or`` (tightest to loosest binding, in
that order) with parentheses, plus ``N of PATTERN`` / ``all of
PATTERN`` where PATTERN is ``them`` or a selection-name prefix with a
trailing ``*``.  Operators are case-insensitive; selection names are
case-sensitive.
"""

from .errors import RuleError

__all__ = ["compile_condition", "evaluate"]

_PARENS = "()"


def _is_integer_token(text):
    """True for plain ASCII decimal integers like ``3`` (not ``1.5`` or ``²``)."""
    return text.isascii() and text.isdigit()


def _tokenize(text):
    if not isinstance(text, str):
        raise RuleError("condition must be a string")
    tokens = []
    index, size = 0, len(text)
    while index < size:
        char = text[index]
        if char.isspace():
            index += 1
        elif char in _PARENS:
            tokens.append(("paren", char))
            index += 1
        else:
            end = index
            while end < size and not text[end].isspace() and text[end] not in _PARENS:
                end += 1
            tokens.append(("word", text[index:end]))
            index = end
    return tokens


class _Parser:
    """Recursive-descent parser producing a tuple-based AST."""

    def __init__(self, tokens):
        self._tokens = tokens
        self._pos = 0

    def _peek(self):
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _next(self):
        token = self._peek()
        if token is None:
            raise RuleError("condition syntax error: unexpected end of condition")
        self._pos += 1
        return token

    def _at_operator(self, word):
        token = self._peek()
        return token is not None and token[0] == "word" and token[1].lower() == word

    def parse(self):
        node = self._or()
        leftover = self._peek()
        if leftover is not None:
            raise RuleError("condition syntax error: unexpected {!r}".format(leftover[1]))
        return node

    def _or(self):
        node = self._and()
        while self._at_operator("or"):
            self._next()
            node = ("or", node, self._and())
        return node

    def _and(self):
        node = self._not()
        while self._at_operator("and"):
            self._next()
            node = ("and", node, self._not())
        return node

    def _not(self):
        if self._at_operator("not"):
            self._next()
            return ("not", self._not())
        return self._atom()

    def _atom(self):
        kind, value = self._next()
        if kind == "paren":
            if value != "(":
                raise RuleError("condition syntax error: unexpected ')'")
            node = self._or()
            closing = self._next()
            if closing != ("paren", ")"):
                raise RuleError("condition syntax error: expected ')'")
            return node
        if kind != "word":
            raise RuleError("condition syntax error: unexpected {!r}".format(value))

        nxt = self._peek()
        if (
            nxt is not None
            and nxt[0] == "word"
            and nxt[1].lower() == "of"
            and (value.lower() == "all" or _is_integer_token(value))
        ):
            self._next()
            pattern_kind, pattern_token = self._pattern()
            if value.lower() == "all":
                which = "all"
            else:
                which = int(value)
                if which < 1:
                    raise RuleError(
                        "invalid count {!r}: N must be a positive integer".format(value)
                    )
            return ("of", which, pattern_token, pattern_kind)
        if _is_integer_token(value):
            raise RuleError("condition syntax error: unexpected number {!r}".format(value))
        return ("sel", value)

    def _pattern(self):
        kind, value = self._next()
        if kind != "word":
            raise RuleError("condition syntax error: expected a pattern after 'of'")
        if value == "them":
            return "them", value
        if value.endswith("*"):
            return "glob", value
        raise RuleError(
            "invalid pattern {!r}: must be 'them' or a name with a trailing '*'".format(value)
        )


def _resolve(node, names, known):
    """Check names/patterns and replace patterns with the names they select."""
    kind = node[0]
    if kind == "sel":
        if node[1] not in known:
            raise RuleError("unknown selection name {!r}".format(node[1]))
        return node
    if kind == "not":
        return ("not", _resolve(node[1], names, known))
    if kind in ("and", "or"):
        return (kind, _resolve(node[1], names, known), _resolve(node[2], names, known))
    _, which, pattern, pattern_kind = node
    if pattern_kind == "them":
        selected = list(names)
    else:
        prefix = pattern[:-1]  # the trailing '*' matches any number of characters
        selected = [name for name in names if name.startswith(prefix)]
    if not selected:
        raise RuleError("pattern {!r} matches no selection".format(pattern))
    return ("of", which, selected)


def compile_condition(text, names):
    """Parse and validate a condition against the given selection names."""
    ast = _Parser(_tokenize(text)).parse()
    return _resolve(ast, list(names), set(names))


def evaluate(node, results):
    """Evaluate a compiled condition against ``{name: bool}`` results."""
    kind = node[0]
    if kind == "sel":
        return results[node[1]]
    if kind == "not":
        return not evaluate(node[1], results)
    if kind == "and":
        return evaluate(node[1], results) and evaluate(node[2], results)
    if kind == "or":
        return evaluate(node[1], results) or evaluate(node[2], results)
    _, which, names = node
    hits = sum(1 for name in names if results[name])
    if which == "all":
        return hits == len(names)
    return hits >= which
