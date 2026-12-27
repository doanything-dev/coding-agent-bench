import re

from .errors import RuleError
from .selection import matches, validate_selection

_TOKEN_RE = re.compile(r"\s*(\(|\)|[^\s()]+)")


def _tokenize(condition):
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    tokens = []
    pos = 0
    while pos < len(condition):
        m = _TOKEN_RE.match(condition, pos)
        if not m:
            if condition[pos:].strip() == "":
                break
            raise RuleError(f"invalid condition syntax near {condition[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


class _Parser:
    def __init__(self, tokens, selection_names):
        self.tokens = tokens
        self.i = 0
        self.names = selection_names
        self.referenced = set()

    def peek(self):
        if self.i < len(self.tokens):
            return self.tokens[self.i]
        return None

    def next(self):
        tok = self.peek()
        if tok is None:
            raise RuleError("unexpected end of condition")
        self.i += 1
        return tok

    def parse(self):
        node = self.parse_or()
        if self.i != len(self.tokens):
            raise RuleError(f"unexpected token: {self.peek()!r}")
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek() is not None and self.peek().lower() == "or":
            self.next()
            right = self.parse_and()
            node = ("or", node, right)
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.peek() is not None and self.peek().lower() == "and":
            self.next()
            right = self.parse_not()
            node = ("and", node, right)
        return node

    def parse_not(self):
        tok = self.peek()
        if tok is not None and tok.lower() == "not":
            self.next()
            return ("not", self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        tok = self.next()
        if tok == "(":
            node = self.parse_or()
            if self.next() != ")":
                raise RuleError("expected ')'")
            return node
        if tok == ")":
            raise RuleError("unexpected ')'")

        # Quantifier: N of PATTERN / all of PATTERN
        quant = None
        if tok.lower() == "all":
            quant = "all"
        elif tok.isdigit():
            quant = int(tok)
            if quant <= 0:
                raise RuleError("quantifier must be positive")
        if quant is not None:
            nxt = self.peek()
            if nxt is not None and nxt.lower() == "of":
                self.next()
                pattern = self.next()
                if pattern in ("(", ")"):
                    raise RuleError("expected quantifier pattern")
                return self.resolve_quantifier(quant, pattern)
            if tok.isdigit():
                raise RuleError(f"unexpected token: {tok!r}")
            # 'all' not followed by 'of': fall through as selection name
            tok = "all"

        if tok.lower() in ("and", "or"):
            raise RuleError(f"unexpected operator: {tok!r}")
        if tok.lower() in ("of",):
            raise RuleError(f"unexpected token: {tok!r}")
        if tok not in self.names:
            raise RuleError(f"unknown selection name: {tok!r}")
        self.referenced.add(tok)
        return ("sel", tok)

    def resolve_quantifier(self, quant, pattern):
        if pattern.lower() == "them":
            matched = list(self.names)
        elif pattern.endswith("*"):
            prefix = pattern[:-1]
            matched = [n for n in self.names if n.startswith(prefix)]
        else:
            raise RuleError(f"invalid selection pattern: {pattern!r}")
        if not matched:
            raise RuleError(f"pattern matches no selection: {pattern!r}")
        return ("quant", quant, matched)


def _validate_condition(condition, names):
    tokens = _tokenize(condition)
    if not tokens:
        raise RuleError("empty condition")
    parser = _Parser(tokens, names)
    ast = parser.parse()
    return ast


def _eval(node, values):
    tag = node[0]
    if tag == "sel":
        return values[node[1]]
    if tag == "not":
        return not _eval(node[1], values)
    if tag == "and":
        return _eval(node[1], values) and _eval(node[2], values)
    if tag == "or":
        return _eval(node[1], values) or _eval(node[2], values)
    if tag == "quant":
        quant, matched = node[1], node[2]
        count = sum(1 for n in matched if values[n])
        if quant == "all":
            return count == len(matched)
        return count >= quant
    raise RuleError(f"invalid condition node: {node!r}")


def parse_rule(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")
    names = [k for k in detection.keys() if k != "condition"]
    for name in names:
        validate_selection(detection[name])
    ast = _validate_condition(detection["condition"], names)
    return detection, names, ast


def evaluate(rule, event, parsed=None):
    if parsed is None:
        parsed = parse_rule(rule)
    detection, names, ast = parsed
    values = {name: matches(detection[name], event) for name in names}
    return _eval(ast, values)
