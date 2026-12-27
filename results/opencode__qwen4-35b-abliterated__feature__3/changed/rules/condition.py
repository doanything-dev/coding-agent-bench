import re

from .errors import RuleError
from .selection import matches

_TOKEN = re.compile(r"\(|\)|[^\s()]+")


def parse(condition):
    """Parse a condition string into a node tree, or raise RuleError."""
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    tokens = _TOKEN.findall(condition)
    if not tokens:
        raise RuleError("syntax error: empty condition")
    parser = _Parser(tokens)
    node = parser.parse_or()
    if parser.pos != len(tokens):
        raise RuleError("syntax error in condition: %r" % (condition,))
    return node


class _Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def parse_or(self):
        node = self.parse_and()
        while self.peek() is not None and self.peek().lower() == "or":
            self.pos += 1
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.peek() is not None and self.peek().lower() == "and":
            self.pos += 1
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self):
        tok = self.peek()
        if tok is not None and tok.lower() == "not":
            self.pos += 1
            return ("not", self.parse_not())
        return self.parse_atom()

    def parse_atom(self):
        tok = self.peek()
        if tok is None:
            raise RuleError("syntax error: unexpected end of condition")
        if tok == "(":
            self.pos += 1
            node = self.parse_or()
            if self.peek() != ")":
                raise RuleError("syntax error: missing ')'")
            self.pos += 1
            return node
        if tok.isdigit():
            self.pos += 1
            return self.parse_of(int(tok))
        if tok.lower() == "all":
            self.pos += 1
            return self.parse_of(None)
        self.pos += 1
        return ("sel", tok)

    def parse_of(self, limit):
        tok = self.peek()
        if tok is None or tok.lower() != "of":
            raise RuleError("syntax error: expected 'of'")
        self.pos += 1
        pattern = self.peek()
        if pattern is None:
            raise RuleError("syntax error: missing pattern after 'of'")
        self.pos += 1
        return ("count", limit, pattern)


def pattern_names(pattern, detection):
    """Selection names matched by a PATTERN, or a RuleError."""
    names = [k for k in detection if k != "condition"]
    if pattern.lower() == "them":
        selected = names
    elif pattern.endswith("*"):
        prefix = pattern[:-1]
        selected = [n for n in names if n.startswith(prefix)]
    else:
        raise RuleError("invalid pattern: %s" % (pattern,))
    if not selected:
        raise RuleError("pattern matches no selection: %s" % (pattern,))
    return selected


def check_names(node, detection):
    """Raise RuleError if the condition references unknown selections."""
    kind = node[0]
    if kind == "sel":
        if node[1] not in detection:
            raise RuleError("unknown selection: %s" % node[1])
    elif kind in ("and", "or"):
        check_names(node[1], detection)
        check_names(node[2], detection)
    elif kind == "not":
        check_names(node[1], detection)
    elif kind == "count":
        pattern_names(node[2], detection)


def evaluate(node, detection, event):
    kind = node[0]
    if kind == "sel":
        name = node[1]
        if name not in detection:
            raise RuleError("unknown selection: %s" % name)
        return matches(detection[name], event)
    if kind == "not":
        return not evaluate(node[1], detection, event)
    if kind == "and":
        return evaluate(node[1], detection, event) and evaluate(node[2], detection, event)
    if kind == "or":
        return evaluate(node[1], detection, event) or evaluate(node[2], detection, event)
    if kind == "count":
        limit, pattern = node[1], node[2]
        names = pattern_names(pattern, detection)
        hits = sum(1 for name in names if matches(detection[name], event))
        if limit is None:
            return hits == len(names)
        return hits >= limit
    raise RuleError("invalid condition node: %r" % (node,))