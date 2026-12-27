import re

from .errors import RuleError

_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


def _tokenize(condition):
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    return _TOKEN_RE.findall(condition)


class _Parser:
    def __init__(self, tokens, selection_names):
        self.tokens = tokens
        self.pos = 0
        self.selection_names = selection_names
        self.selection_set = set(selection_names)

    def peek(self, offset=0):
        index = self.pos + offset
        if index < len(self.tokens):
            return self.tokens[index]
        return None

    def take(self):
        token = self.peek()
        if token is None:
            raise RuleError("condition syntax error: unexpected end of condition")
        self.pos += 1
        return token

    def parse(self):
        if not self.tokens:
            raise RuleError("condition syntax error: empty condition")
        expr = self.parse_or()
        if self.pos != len(self.tokens):
            raise RuleError(
                "condition syntax error: unexpected token %s" % self.tokens[self.pos]
            )
        return expr

    def parse_or(self):
        expr = self.parse_and()
        while self.peek() is not None and self.peek().lower() == "or":
            self.take()
            right = self.parse_and()
            expr = ("or", expr, right)
        return expr

    def parse_and(self):
        expr = self.parse_not()
        while self.peek() is not None and self.peek().lower() == "and":
            self.take()
            right = self.parse_not()
            expr = ("and", expr, right)
        return expr

    def parse_not(self):
        token = self.peek()
        if token is not None and token.lower() == "not":
            self.take()
            return ("not", self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        token = self.peek()
        if token == "(":
            self.take()
            expr = self.parse_or()
            if self.peek() != ")":
                raise RuleError("condition syntax error: missing closing parenthesis")
            self.take()
            return expr
        if token == ")":
            raise RuleError("condition syntax error: unexpected ')'")
        if token is None:
            raise RuleError("condition syntax error: unexpected end of condition")
        return self.parse_atom()

    def parse_atom(self):
        token = self.take()
        lower = token.lower()
        next_token = self.peek()

        is_quantifier = False
        quantifier = None
        if next_token is not None and next_token.lower() == "of":
            if lower == "all":
                is_quantifier = True
                quantifier = "all"
            elif token.isdigit():
                is_quantifier = True
                quantifier = int(token)
                if quantifier <= 0:
                    raise RuleError("condition syntax error: count must be positive")

        if is_quantifier:
            self.take()  # consume "of"
            pattern = self.peek()
            if pattern is None or pattern in ("(", ")"):
                raise RuleError("condition syntax error: missing selection pattern")
            self.take()
            names = self._resolve_pattern(pattern)
            return ("of", quantifier, names)

        if token not in self.selection_set:
            raise RuleError("unknown selection: %s" % token)
        return ("sel", token)

    def _resolve_pattern(self, pattern):
        if pattern.lower() == "them":
            names = list(self.selection_names)
        elif pattern.endswith("*"):
            prefix = pattern[:-1]
            names = [n for n in self.selection_names if n.startswith(prefix)]
        else:
            names = [pattern] if pattern in self.selection_set else []
        if not names:
            raise RuleError("selection pattern matches no selection: %s" % pattern)
        return names


def parse_condition(condition, selection_names):
    tokens = _tokenize(condition)
    return _Parser(tokens, selection_names).parse()


def evaluate(ast, get_selection):
    kind = ast[0]
    if kind == "sel":
        return get_selection(ast[1])
    if kind == "not":
        return not evaluate(ast[1], get_selection)
    if kind == "and":
        return evaluate(ast[1], get_selection) and evaluate(ast[2], get_selection)
    if kind == "or":
        return evaluate(ast[1], get_selection) or evaluate(ast[2], get_selection)
    if kind == "of":
        quantifier, names = ast[1], ast[2]
        matched = sum(1 for name in names if get_selection(name))
        if quantifier == "all":
            return matched == len(names)
        return matched >= quantifier
    raise RuleError("invalid condition")
