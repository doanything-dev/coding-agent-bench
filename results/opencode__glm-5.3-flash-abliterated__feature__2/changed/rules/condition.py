"""Condition parsing and evaluation.

Grammar (operators case-insensitive, selection names case-sensitive)::

    expr    := term ("or" term)*
    term    := factor ("and" factor)*
    factor  := "not" factor | atom
    atom    := "(" expr ")" | quantity "of" pattern | NAME
    quantity:= INT | "all"
    pattern := "them" | NAME "*"

``N of PATTERN`` means at least N of the selections matching PATTERN.
"""

import re

from .errors import RuleError

_TOKEN_RE = re.compile(r"\s*(?:(\d+)|([A-Za-z_]\w*\*?)|([()]))")


def _tokenize(text):
    tokens = []
    pos = 0
    while pos < len(text):
        match = _TOKEN_RE.match(text, pos)
        if match is None:
            if text[pos:].strip():
                raise RuleError("syntax error in condition: %r" % text)
            break
        pos = match.end()
        number, word, paren = match.groups()
        if number is not None:
            tokens.append(("int", int(number)))
        elif word is not None:
            tokens.append(("word", word))
        else:
            tokens.append(("paren", paren))
    return tokens


def _is_keyword(token, keyword):
    return token[0] == "word" and token[1].lower() == keyword


class _Parser:
    def __init__(self, tokens, text):
        self.tokens = tokens
        self.pos = 0
        self.text = text

    def error(self, why):
        raise RuleError("syntax error in condition %r: %s" % (self.text, why))

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def next(self):
        token = self.peek()
        if token is None:
            self.error("unexpected end of condition")
        self.pos += 1
        return token

    def parse(self):
        node = self.expr()
        if self.peek() is not None:
            self.error("unexpected token %r" % (self.peek()[1],))
        return node

    def expr(self):
        node = self.term()
        while _is_keyword(self.peek() or (None, None), "or"):
            self.next()
            node = ("or", node, self.term())
        return node

    def term(self):
        node = self.factor()
        while _is_keyword(self.peek() or (None, None), "and"):
            self.next()
            node = ("and", node, self.factor())
        return node

    def factor(self):
        token = self.peek()
        if token is None:
            self.error("unexpected end of condition")
        if _is_keyword(token, "not"):
            self.next()
            return ("not", self.factor())
        return self.atom()

    def atom(self):
        token = self.next()
        kind, value = token
        if kind == "paren" and value == "(":
            node = self.expr()
            closing = self.next()
            if closing != ("paren", ")"):
                self.error("expected ')'")
            return node
        if kind == "int":
            return self.of(value)
        if kind == "word":
            if value.lower() == "all":
                return self.of("all")
            if value.lower() in ("of", "them", "and", "or", "not"):
                self.error("unexpected keyword %r" % value)
            return ("name", value)
        self.error("unexpected token %r" % (value,))

    def of(self, quantity):
        token = self.next()
        if not _is_keyword(token, "of"):
            self.error("expected 'of'")
        pattern = self.next()
        if pattern[0] != "word":
            self.error("expected a pattern after 'of'")
        return ("of", quantity, pattern[1])


def parse(condition):
    """Parse a condition expression into an AST; raises RuleError."""
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    return _Parser(_tokenize(condition), condition).parse()


def expand_pattern(pattern, names):
    """Return the selection names matching a ``1 of`` pattern."""
    if pattern.lower() == "them":
        return list(names)
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        return [n for n in names if n.startswith(prefix)]
    # A plain name in a quantified expression must exist as a selection.
    return [pattern] if pattern in names else []


def validate_node(node, names):
    """Check that every referenced selection exists (quantifier patterns
    must match at least one selection)."""
    kind = node[0]
    if kind in ("and", "or"):
        validate_node(node[1], names)
        validate_node(node[2], names)
    elif kind == "not":
        validate_node(node[1], names)
    elif kind == "name":
        if node[1] not in names:
            raise RuleError("unknown selection name %r" % node[1])
    else:  # of
        quantity, pattern = node[1], node[2]
        if quantity != "all" and quantity < 1:
            raise RuleError("quantity must be a positive integer, got %r" % (quantity,))
        matched = expand_pattern(pattern, names)
        if not matched:
            raise RuleError("pattern %r matches no selection" % node[2])


def evaluate(node, results):
    """Evaluate an AST against a mapping of selection name -> bool."""
    kind = node[0]
    if kind == "and":
        return evaluate(node[1], results) and evaluate(node[2], results)
    if kind == "or":
        return evaluate(node[1], results) or evaluate(node[2], results)
    if kind == "not":
        return not evaluate(node[1], results)
    if kind == "name":
        return results[node[1]]
    # ("of", quantity, pattern): at least quantity selections matched.
    quantity, pattern = node[1], node[2]
    names = expand_pattern(pattern, list(results))
    if quantity == "all":
        return all(results[n] for n in names)
    return sum(results[n] for n in names) >= quantity
