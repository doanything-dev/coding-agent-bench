from .errors import RuleError


def _tokenize(text):
    tokens = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch in "()":
            tokens.append(ch)
            i += 1
            continue
        j = i
        while j < n and not text[j].isspace() and text[j] not in "()":
            j += 1
        tokens.append(text[i:j])
        i = j
    return tokens


class _Parser:
    def __init__(self, text, selection_names):
        self.tokens = _tokenize(text)
        self.pos = 0
        self.selection_names = set(selection_names)

    def _peek(self):
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def _advance(self):
        token = self._peek()
        if token is None:
            raise RuleError("unexpected end of condition")
        self.pos += 1
        return token

    def parse(self):
        if not self.tokens:
            raise RuleError("empty condition")
        node = self._parse_or()
        if self._peek() is not None:
            raise RuleError(f"unexpected token {self._peek()!r} in condition")
        return node

    def _parse_or(self):
        nodes = [self._parse_and()]
        while self._peek() is not None and self._peek().lower() == "or":
            self.pos += 1
            nodes.append(self._parse_and())
        if len(nodes) == 1:
            return nodes[0]
        return ("or", nodes)

    def _parse_and(self):
        nodes = [self._parse_not()]
        while self._peek() is not None and self._peek().lower() == "and":
            self.pos += 1
            nodes.append(self._parse_not())
        if len(nodes) == 1:
            return nodes[0]
        return ("and", nodes)

    def _parse_not(self):
        token = self._peek()
        if token is not None and token.lower() == "not":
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

        lower = token.lower()
        if lower == "all":
            self.pos += 1
            self._expect_of()
            names = self._parse_pattern()
            return ("of", len(names), names)
        if token.isascii() and token.isdigit():
            count = int(token)
            if count <= 0:
                raise RuleError("quantifier count must be positive")
            self.pos += 1
            self._expect_of()
            names = self._parse_pattern()
            return ("of", count, names)
        if lower in ("and", "or", "of"):
            raise RuleError(f"unexpected operator {token!r} in condition")
        if lower in ("them",):
            raise RuleError(f"unexpected {token!r} in condition")

        self.pos += 1
        if token not in self.selection_names:
            raise RuleError(f"unknown selection {token!r}")
        return ("sel", token)

    def _expect_of(self):
        token = self._peek()
        if token is None or token.lower() != "of":
            raise RuleError("expected 'of' after quantifier")
        self.pos += 1

    def _parse_pattern(self):
        token = self._peek()
        if token is None or token in ("(", ")"):
            raise RuleError("expected pattern after 'of'")
        self.pos += 1
        if token.lower() == "them":
            names = sorted(self.selection_names)
            if not names:
                raise RuleError("pattern 'them' matches no selection")
            return names
        if token.endswith("*"):
            prefix = token[:-1]
            names = sorted(n for n in self.selection_names if n.startswith(prefix))
            if not names:
                raise RuleError(f"pattern {token!r} matches no selection")
            return names
        if token in self.selection_names:
            return [token]
        raise RuleError(f"pattern {token!r} matches no selection")


def parse_condition(text, selection_names):
    if not isinstance(text, str):
        raise RuleError("condition must be a string")
    return _Parser(text, selection_names).parse()


def evaluate(node, lookup):
    kind = node[0]
    if kind == "sel":
        return lookup(node[1])
    if kind == "not":
        return not evaluate(node[1], lookup)
    if kind == "and":
        return all(evaluate(child, lookup) for child in node[1])
    if kind == "or":
        return any(evaluate(child, lookup) for child in node[1])
    if kind == "of":
        required = node[1]
        matched = 0
        for name in node[2]:
            if lookup(name):
                matched += 1
                if matched >= required:
                    return True
        return matched >= required
    raise RuleError(f"invalid condition node {node!r}")
