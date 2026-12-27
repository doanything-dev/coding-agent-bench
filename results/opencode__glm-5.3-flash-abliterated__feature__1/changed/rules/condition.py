import re

from .errors import RuleError

_TOKEN_RE = re.compile(
    r"""\s*(?:
        (?P<lparen>\() |
        (?P<rparen>\)) |
        (?P<number>\d+) |
        (?P<name>[A-Za-z_][A-Za-z0-9_]*\*?) |
        (?P<bad>.)
    )""",
    re.VERBOSE,
)


def tokenize(condition):
    tokens = []
    pos = 0
    while pos < len(condition):
        m = _TOKEN_RE.match(condition, pos)
        if not m or m.group("bad"):
            raise RuleError("condition syntax error: %r" % (condition,))
        pos = m.end()
        for kind in ("lparen", "rparen", "number", "name"):
            value = m.group(kind)
            if value is not None:
                tokens.append((kind, value))
                break
    return tokens


class _Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.i = 0

    def peek(self):
        if self.i < len(self.tokens):
            return self.tokens[self.i]
        return (None, None)

    def peek_keyword(self, word):
        kind, value = self.peek()
        return kind == "name" and value.lower() == word

    def next(self):
        token = self.peek()
        self.i += 1
        return token

    def parse(self):
        node = self.parse_or()
        if self.i != len(self.tokens):
            raise RuleError("condition syntax error")
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek_keyword("or"):
            self.next()
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.peek_keyword("and"):
            self.next()
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self):
        if self.peek_keyword("not"):
            self.next()
            return ("not", self.parse_not())
        return self.parse_atom()

    def parse_atom(self):
        kind, value = self.next()
        if kind == "lparen":
            node = self.parse_or()
            if self.next()[0] != "rparen":
                raise RuleError("condition syntax error")
            return node
        if kind == "number" or (kind == "name" and value.lower() == "all"):
            if not self.peek_keyword("of"):
                raise RuleError("condition syntax error")
            self.next()
            kind2, pattern = self.next()
            if kind2 != "name" or pattern.lower() in ("and", "or", "not", "of", "all"):
                raise RuleError("condition syntax error")
            if "*" in pattern[:-1]:
                raise RuleError("condition syntax error")
            if kind == "number":
                return ("of", pattern, int(value))
            return ("of", pattern, "all")
        if kind == "name":
            if value.lower() in ("and", "or", "not", "of"):
                raise RuleError("condition syntax error")
            return ("name", value)
        raise RuleError("condition syntax error")


def parse(condition):
    """Parse a condition string into an evaluable tree."""
    if not isinstance(condition, str) or not condition.strip():
        raise RuleError("condition syntax error")
    tokens = tokenize(condition)
    if not tokens:
        raise RuleError("condition syntax error")
    return _Parser(tokens).parse()


def evaluate(node, names, evaluator):
    """Evaluate a parsed tree. evaluator(name) -> bool."""
    kind = node[0]
    if kind == "name":
        if node[1] not in names:
            raise RuleError("unknown selection name: %r" % (node[1],))
        return evaluator(node[1])
    if kind == "not":
        return not evaluate(node[1], names, evaluator)
    if kind == "and":
        return evaluate(node[1], names, evaluator) and evaluate(node[2], names, evaluator)
    if kind == "or":
        return evaluate(node[1], names, evaluator) or evaluate(node[2], names, evaluator)
    if kind == "of":
        _, pattern, count = node
        matches = [name for name in names if _glob_match(pattern, name) and evaluator(name)]
        if count == "all":
            return len(matches) == len([n for n in names if _glob_match(pattern, n)])
        return len(matches) >= count
    raise RuleError("condition syntax error")


def _glob_match(pattern, name):
    if pattern == "them":
        return True
    if "*" in pattern:
        head, _, tail = pattern.partition("*")
        return name.startswith(head) and name.endswith(tail) and len(name) >= len(head) + len(tail)
    return name == pattern


def validate_condition(condition, names):
    """Parse the condition and check that every referenced selection exists."""
    tree = parse(condition)
    _check_names(tree, names)
    return tree


def _check_names(tree, names):
    kind = tree[0]
    if kind == "name":
        if tree[1] not in names:
            raise RuleError("unknown selection name: %r" % (tree[1],))
    elif kind == "not":
        _check_names(tree[1], names)
    elif kind in ("and", "or"):
        _check_names(tree[1], names)
        _check_names(tree[2], names)
    elif kind == "of":
        pattern = tree[1]
        matched = [name for name in names if _glob_match(pattern, name)]
        if not matched:
            raise RuleError("condition pattern %r matches no selection" % (pattern,))