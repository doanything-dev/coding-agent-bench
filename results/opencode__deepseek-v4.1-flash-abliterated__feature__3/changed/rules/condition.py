import re

from .errors import RuleError


def _tokenize(text):
    if not isinstance(text, str):
        raise RuleError("condition must be a string")
    return re.findall(r"\(|\)|[^\s()]+", text)


class _Parser:
    def __init__(self, condition, selection_names):
        self.tokens = _tokenize(condition)
        self.pos = 0
        self.selection_names = set(selection_names)
        self.selection_order = list(selection_names)

    def peek(self):
        if self.pos >= len(self.tokens):
            return None
        return self.tokens[self.pos]

    def take(self):
        token = self.peek()
        if token is None:
            raise RuleError("condition syntax error: unexpected end")
        self.pos += 1
        return token

    def parse(self):
        node = self.parse_or()
        if self.pos != len(self.tokens):
            raise RuleError("condition syntax error: unexpected token %r" % self.peek())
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
        token = self.peek()
        if token is not None and token.lower() == "not":
            self.take()
            return ("not", self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        token = self.peek()
        if token is None:
            raise RuleError("condition syntax error: unexpected end")
        if token == "(":
            self.take()
            node = self.parse_or()
            if self.peek() != ")":
                raise RuleError("condition syntax error: missing ')'")
            self.take()
            return node
        if token == ")":
            raise RuleError("condition syntax error: unexpected ')'")

        lower = token.lower()
        if lower == "all" or token.isdigit():
            if token.isdigit() and int(token) <= 0:
                raise RuleError("condition syntax error: count must be positive")
            self.take()
            of_token = self.peek()
            if of_token is None or of_token.lower() != "of":
                raise RuleError("condition syntax error: expected 'of'")
            self.take()
            return self.parse_of(token)

        if lower in ("and", "or", "of", "not"):
            raise RuleError("condition syntax error: unexpected %r" % token)

        self.take()
        if token not in self.selection_names:
            raise RuleError("unknown selection: %s" % token)
        return ("sel", token)

    def parse_of(self, quantifier):
        pattern = self.peek()
        if pattern is None:
            raise RuleError("condition syntax error: missing pattern")
        self.take()
        if pattern.lower() == "them":
            names = list(self.selection_order)
        elif pattern.endswith("*"):
            prefix = pattern[:-1]
            names = [n for n in self.selection_order if n.startswith(prefix)]
        else:
            raise RuleError("condition syntax error: invalid pattern %r" % pattern)

        if not names:
            raise RuleError("pattern %r matches no selection" % pattern)

        if quantifier.lower() == "all":
            return ("quant", len(names), tuple(names))
        required = int(quantifier)
        return ("quant", required, tuple(names))


def parse_condition(condition, selection_names):
    return _Parser(condition, selection_names).parse()


def evaluate(node, get_value):
    kind = node[0]
    if kind == "sel":
        return get_value(node[1])
    if kind == "not":
        return not evaluate(node[1], get_value)
    if kind == "and":
        return evaluate(node[1], get_value) and evaluate(node[2], get_value)
    if kind == "or":
        return evaluate(node[1], get_value) or evaluate(node[2], get_value)
    if kind == "quant":
        required = node[1]
        count = sum(1 for name in node[2] if get_value(name))
        return count >= required
    raise RuleError("invalid condition node")
