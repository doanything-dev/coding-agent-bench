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
        start = i
        while i < n and not text[i].isspace() and text[i] not in "()":
            i += 1
        tokens.append(text[start:i])
    return tokens


class _Parser:
    def __init__(self, tokens, selection_names):
        self.tokens = tokens
        self.pos = 0
        self.selection_names = list(selection_names)

    def peek(self, offset=0):
        i = self.pos + offset
        if i < len(self.tokens):
            return self.tokens[i]
        return None

    def take(self):
        tok = self.peek()
        if tok is None:
            raise RuleError("syntax error in condition: unexpected end")
        self.pos += 1
        return tok

    def parse(self):
        if not self.tokens:
            raise RuleError("syntax error in condition: empty condition")
        node = self.parse_or()
        if self.pos != len(self.tokens):
            raise RuleError(
                "syntax error in condition: unexpected token %r" % (self.peek(),)
            )
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek() is not None and self.peek().lower() == "or":
            self.take()
            right = self.parse_and()
            node = ("or", node, right)
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.peek() is not None and self.peek().lower() == "and":
            self.take()
            right = self.parse_not()
            node = ("and", node, right)
        return node

    def parse_not(self):
        tok = self.peek()
        if tok is not None and tok.lower() == "not":
            self.take()
            return ("not", self.parse_not())
        return self.parse_primary()

    def _is_quantifier(self):
        tok = self.peek()
        if tok is None:
            return False
        nxt = self.peek(1)
        if nxt is None or nxt.lower() != "of":
            return False
        return (tok.isascii() and tok.isdigit()) or tok.lower() == "all"

    def parse_primary(self):
        tok = self.peek()
        if tok is None:
            raise RuleError("syntax error in condition: unexpected end")
        if tok == "(":
            self.take()
            node = self.parse_or()
            if self.peek() != ")":
                raise RuleError("syntax error in condition: missing ')'")
            self.take()
            return node
        if tok == ")":
            raise RuleError("syntax error in condition: unexpected ')'")
        if tok.lower() in ("and", "or", "of"):
            raise RuleError("syntax error in condition: unexpected %r" % (tok,))

        if self._is_quantifier():
            count_tok = self.take()
            self.take()  # "of"
            pattern = self.peek()
            if pattern is None or pattern in "()":
                raise RuleError("syntax error in condition: missing pattern")
            self.take()

            if pattern.lower() == "them":
                selected = list(self.selection_names)
            elif pattern.endswith("*"):
                prefix = pattern[:-1]
                selected = [n for n in self.selection_names if n.startswith(prefix)]
            else:
                raise RuleError(
                    "syntax error in condition: invalid pattern %r" % (pattern,)
                )

            if not selected:
                raise RuleError("condition pattern %r matches no selection" % (pattern,))

            if count_tok.lower() == "all":
                needed = len(selected)
            else:
                needed = int(count_tok)
                if needed <= 0:
                    raise RuleError("invalid count in condition: %r" % (count_tok,))
            return ("quant", needed, selected)

        name = self.take()
        if name not in self.selection_names:
            raise RuleError("unknown selection %r" % (name,))
        return ("sel", name)


def compile_condition(condition, selection_names):
    if not isinstance(condition, str):
        raise RuleError("syntax error in condition: not a string")
    tokens = _tokenize(condition)
    return _Parser(tokens, selection_names).parse()


def evaluate(node, values):
    kind = node[0]
    if kind == "sel":
        return bool(values[node[1]])
    if kind == "not":
        return not evaluate(node[1], values)
    if kind == "and":
        return evaluate(node[1], values) and evaluate(node[2], values)
    if kind == "or":
        return evaluate(node[1], values) or evaluate(node[2], values)
    if kind == "quant":
        needed, names = node[1], node[2]
        hits = sum(1 for name in names if values[name])
        return hits >= needed
    raise RuleError("invalid compiled condition")
