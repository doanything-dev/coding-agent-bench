"""Condition parsing and evaluation."""

from .errors import RuleError


def _tokenize(text):
    tokens = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
        elif ch in "()":
            tokens.append(ch)
            i += 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in "()":
                j += 1
            tokens.append(text[i:j])
            i = j
    return tokens


class _Parser:
    def __init__(self, tokens, selection_names):
        self.tokens = tokens
        self.pos = 0
        self.selection_names = list(selection_names)
        self.selection_set = set(self.selection_names)

    def _peek(self):
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def _is_keyword(self, token, keyword):
        return isinstance(token, str) and token.lower() == keyword

    def parse(self):
        if not self.tokens:
            raise RuleError("empty condition")
        node = self._parse_or()
        if self.pos != len(self.tokens):
            raise RuleError("unexpected token in condition: %r" % (self.tokens[self.pos],))
        return node

    def _parse_or(self):
        node = self._parse_and()
        while self._is_keyword(self._peek(), "or"):
            self.pos += 1
            right = self._parse_and()
            node = ("or", node, right)
        return node

    def _parse_and(self):
        node = self._parse_not()
        while self._is_keyword(self._peek(), "and"):
            self.pos += 1
            right = self._parse_not()
            node = ("and", node, right)
        return node

    def _parse_not(self):
        if self._is_keyword(self._peek(), "not"):
            self.pos += 1
            return ("not", self._parse_not())
        return self._parse_primary()

    def _parse_primary(self):
        token = self._peek()
        if token is None:
            raise RuleError("unexpected end of condition")
        if token == "(":
            self.pos += 1
            node = self._parse_or()
            if self._peek() != ")":
                raise RuleError("missing closing parenthesis in condition")
            self.pos += 1
            return node
        if token == ")":
            raise RuleError("unexpected ')' in condition")

        # Possible quantifier: N of PATTERN / all of PATTERN
        lowered = token.lower()
        is_number = token.isdigit()
        if (is_number or lowered == "all") and self._is_keyword(self._peek_at(1), "of"):
            self.pos += 2
            if is_number:
                count = int(token)
                if count <= 0:
                    raise RuleError("quantifier must be positive: %r" % (token,))
            else:
                count = None  # all
            return self._parse_pattern(count)

        self.pos += 1
        if token not in self.selection_set:
            raise RuleError("unknown selection: %r" % (token,))
        return ("sel", token)

    def _peek_at(self, offset):
        index = self.pos + offset
        if index < len(self.tokens):
            return self.tokens[index]
        return None

    def _parse_pattern(self, count):
        token = self._peek()
        if token is None or token in "()":
            raise RuleError("expected pattern after 'of'")
        self.pos += 1
        if token.lower() == "them":
            names = list(self.selection_names)
        elif token.endswith("*"):
            prefix = token[:-1]
            names = [name for name in self.selection_names if name.startswith(prefix)]
        else:
            raise RuleError("invalid selection pattern: %r" % (token,))
        if not names:
            raise RuleError("pattern matches no selection: %r" % (token,))
        return ("count", count, tuple(names))


def compile_condition(condition, selection_names):
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    tokens = _tokenize(condition)
    return _Parser(tokens, selection_names).parse()


def evaluate(node, selection_results):
    kind = node[0]
    if kind == "sel":
        return bool(selection_results[node[1]])
    if kind == "not":
        return not evaluate(node[1], selection_results)
    if kind == "and":
        return evaluate(node[1], selection_results) and evaluate(node[2], selection_results)
    if kind == "or":
        return evaluate(node[1], selection_results) or evaluate(node[2], selection_results)
    if kind == "count":
        count, names = node[1], node[2]
        matched = sum(1 for name in names if selection_results[name])
        if count is None:
            return matched == len(names)
        return matched >= count
    raise RuleError("invalid condition node")
