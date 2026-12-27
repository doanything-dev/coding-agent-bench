"""Condition expression parser per SPEC.md (rules 7-8)."""

from .errors import RuleError

_OPERATORS = ("and", "or", "not")


class _Token:
    __slots__ = ("kind", "value")

    def __init__(self, kind, value):
        self.kind = kind  # "name", "number", "lparen", "rparen"
        self.value = value

    def __repr__(self):
        return "Token(%s, %r)" % (self.kind, self.value)


def _tokenize(text):
    tokens = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if c == "(":
            tokens.append(_Token("lparen", c))
            i += 1
            continue
        if c == ")":
            tokens.append(_Token("rparen", c))
            i += 1
            continue
        if c.isdigit():
            j = i
            while j < n and text[j].isdigit():
                j += 1
            tokens.append(_Token("number", text[i:j]))
            i = j
            continue
        if c.isalnum() or c == "_" or c == "*":
            j = i
            while j < n and (text[j].isalnum() or text[j] in "_*"):
                j += 1
            word = text[i:j]
            if word.lower() in _OPERATORS:
                tokens.append(_Token(word.lower(), word))
            else:
                tokens.append(_Token("name", word))
            i = j
            continue
        raise RuleError("invalid character in condition: %r" % c)
    return tokens


class _Parser:
    """Recursive descent parser: or_expr / and_expr / not_expr / atom."""

    def __init__(self, tokens, names):
        self.tokens = tokens
        self.pos = 0
        self.names = names

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def next(self):
        token = self.peek()
        if token is None:
            raise RuleError("unexpected end of condition")
        self.pos += 1
        return token

    def parse(self):
        node = self.or_expr()
        if self.peek() is not None:
            raise RuleError("unexpected token in condition: %r" % self.peek().value)
        return node

    def or_expr(self):
        node = self.and_expr()
        while True:
            token = self.peek()
            if token is not None and token.kind == "or":
                self.next()
                node = ("or", node, self.and_expr())
            else:
                return node

    def and_expr(self):
        node = self.not_expr()
        while True:
            token = self.peek()
            if token is not None and token.kind == "and":
                self.next()
                node = ("and", node, self.not_expr())
            else:
                return node

    def not_expr(self):
        token = self.peek()
        if token is not None and token.kind == "not":
            self.next()
            return ("not", self.not_expr())
        return self.atom()

    def atom(self):
        token = self.next()
        if token.kind == "lparen":
            node = self.or_expr()
            closing = self.next()
            if closing.kind != "rparen":
                raise RuleError("expected ')' in condition")
            return node
        if token.kind == "number":
            of = self.next()
            if of.kind != "name" or of.value.lower() != "of":
                raise RuleError("expected 'of' after count in condition")
            pattern = self.next()
            if pattern.kind != "name":
                raise RuleError("expected selection pattern after 'of'")
            return ("count", int(token.value), self.pattern_names(pattern.value))
        if token.kind == "name":
            if token.value.lower() == "all":
                of = self.next()
                if of.kind != "name" or of.value.lower() != "of":
                    raise RuleError("expected 'of' after 'all' in condition")
                pattern = self.next()
                if pattern.kind != "name":
                    raise RuleError("expected selection pattern after 'of'")
                names = self.pattern_names(pattern.value)
                return ("count", len(names), names)
            return ("sel", [self._check_name(token.value)])
        raise RuleError("unexpected token in condition: %r" % token.value)

    def pattern_names(self, pattern):
        """Resolve a `of PATTERN` pattern to selection names."""
        if pattern.lower() == "them":
            names = list(self.names)
        elif pattern.endswith("*"):
            prefix = pattern[:-1]
            names = [n for n in self.names if n.startswith(prefix)]
        else:
            names = [pattern]
        if not names:
            raise RuleError("pattern %r matches no selection" % pattern)
        return [self._check_name(n) for n in names]

    def _check_name(self, name):
        if name not in self.names:
            raise RuleError("unknown selection name: %r" % name)
        return name


def parse(condition, names):
    """Parse a condition string; names is the set of selection names.

    Returns an AST of tuples: ("sel", [names]) | ("not", node)
    | ("and", a, b) | ("or", a, b) | ("count", n, [names]).
    """
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    tokens = _tokenize(condition)
    if not tokens:
        raise RuleError("empty condition")
    return _Parser(tokens, names).parse()


def evaluate(node, matched):
    """Evaluate the AST given a mapping of selection name -> bool."""
    kind = node[0]
    if kind == "sel":
        return any(matched[n] for n in node[1])
    if kind == "not":
        return not evaluate(node[1], matched)
    if kind == "and":
        return evaluate(node[1], matched) and evaluate(node[2], matched)
    if kind == "or":
        return evaluate(node[1], matched) or evaluate(node[2], matched)
    if kind == "count":
        return sum(1 for n in node[2] if matched[n]) >= node[1]
    raise RuleError("invalid condition node: %r" % kind)
