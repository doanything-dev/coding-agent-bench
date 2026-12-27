import re

from .errors import RuleError

_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


class _Parser:
    def __init__(self, tokens, selection_names):
        self.tokens = tokens
        self.pos = 0
        self.selection_names = list(selection_names)
        self.selection_set = set(selection_names)

    def peek(self, offset=0):
        idx = self.pos + offset
        if idx < len(self.tokens):
            return self.tokens[idx]
        return None

    def take(self):
        tok = self.peek()
        if tok is None:
            raise RuleError("unexpected end of condition")
        self.pos += 1
        return tok

    @staticmethod
    def _is_kw(tok, keyword):
        return tok is not None and tok.lower() == keyword

    def parse(self):
        node = self.parse_or()
        if self.peek() is not None:
            raise RuleError("unexpected token %r in condition" % (self.peek(),))
        return node

    def parse_or(self):
        node = self.parse_and()
        while self._is_kw(self.peek(), "or"):
            self.take()
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while self._is_kw(self.peek(), "and"):
            self.take()
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self):
        if self._is_kw(self.peek(), "not"):
            self.take()
            return ("not", self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        tok = self.peek()
        if tok is None:
            raise RuleError("unexpected end of condition")

        if tok == "(":
            self.take()
            node = self.parse_or()
            if self.peek() != ")":
                raise RuleError("expected ')' in condition")
            self.take()
            return node

        if tok == ")":
            raise RuleError("unexpected ')' in condition")

        nxt = self.peek(1)

        if self._is_kw(tok, "all") and self._is_kw(nxt, "of"):
            self.take()
            self.take()
            return self._parse_of(None)

        if tok.isascii() and tok.isdigit() and self._is_kw(nxt, "of"):
            number = int(tok)
            if number <= 0:
                raise RuleError("quantifier must be a positive integer")
            self.take()
            self.take()
            return self._parse_of(number)

        # Selection name
        if tok.lower() in ("and", "or", "of"):
            raise RuleError("unexpected token %r in condition" % (tok,))
        self.take()
        if tok not in self.selection_set:
            raise RuleError("unknown selection %r" % (tok,))
        return ("name", tok)

    def _parse_of(self, number):
        tok = self.peek()
        if tok is None or tok in ("(", ")"):
            raise RuleError("expected pattern after 'of'")
        self.take()

        if tok.lower() == "them":
            candidates = list(self.selection_names)
        else:
            if not tok.endswith("*"):
                raise RuleError("invalid selection pattern %r" % (tok,))
            prefix = tok[:-1]
            if "*" in prefix:
                raise RuleError("invalid selection pattern %r" % (tok,))
            candidates = [n for n in self.selection_names if n.startswith(prefix)]

        if not candidates:
            raise RuleError("pattern %r matches no selection" % (tok,))

        return ("of", number, tuple(candidates))


def parse_condition(condition, selection_names):
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    tokens = _TOKEN_RE.findall(condition)
    if not tokens:
        raise RuleError("missing condition")
    return _Parser(tokens, selection_names).parse()


def evaluate(node, results):
    kind = node[0]
    if kind == "name":
        return bool(results[node[1]])
    if kind == "not":
        return not evaluate(node[1], results)
    if kind == "and":
        return evaluate(node[1], results) and evaluate(node[2], results)
    if kind == "or":
        return evaluate(node[1], results) or evaluate(node[2], results)
    if kind == "of":
        _, number, candidates = node
        hits = sum(1 for name in candidates if results[name])
        if number is None:
            return hits == len(candidates)
        return hits >= number
    raise RuleError("internal condition error")
