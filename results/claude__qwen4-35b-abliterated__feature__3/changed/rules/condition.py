import re

from .errors import RuleError

_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")
_NUM_RE = re.compile(r"\d+")

_KEYWORDS = ("and", "or", "not", "of", "them", "all")


def _tokenize(text):
    tokens = []
    pos = 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        if text[pos] == "(":
            tokens.append(("(", None))
            pos += 1
        elif text[pos] == ")":
            tokens.append((")", None))
            pos += 1
        elif text[pos] == "*":
            tokens.append(("*", None))
            pos += 1
        else:
            m = _WORD_RE.match(text, pos)
            if m:
                tokens.append(("word", m.group(0)))
                pos = m.end()
                continue
            m = _NUM_RE.match(text, pos)
            if m:
                tokens.append(("num", m.group(0)))
                pos = m.end()
                continue
            raise RuleError("syntax error in condition: %r" % (text[pos],))
    if not tokens:
        raise RuleError("syntax error: empty condition")
    return tokens


def _is_keyword(token, keyword):
    return token is not None and token[0] == "word" and token[1].lower() == keyword


class _Parser:
    def __init__(self, tokens, names):
        self.tokens = tokens
        self.pos = 0
        self.names = list(names)

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def parse(self):
        node = self.parse_or()
        if self.pos < len(self.tokens):
            raise RuleError("unexpected token in condition")
        return node

    def parse_or(self):
        node = self.parse_and()
        while _is_keyword(self.peek(), "or"):
            self.pos += 1
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while _is_keyword(self.peek(), "and"):
            self.pos += 1
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self):
        if _is_keyword(self.peek(), "not"):
            self.pos += 1
            return ("not", self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        token = self.peek()
        if token is None:
            raise RuleError("unexpected end of condition")
        if token[0] == "(":
            self.pos += 1
            node = self.parse_or()
            if self.peek() is None or self.peek()[0] != ")":
                raise RuleError("unbalanced parentheses in condition")
            self.pos += 1
            return node
        if token[0] == "word":
            word = token[1]
            if word.lower() == "all" and self._next_is_of():
                self.pos += 2
                return self._quantifier(None, word)
            if word.lower() == "not" or word.lower() == "of":
                raise RuleError("syntax error: unexpected %r" % (word,))
            # selection reference (names are case-sensitive)
            if word not in self.names:
                raise RuleError("unknown selection name: %r" % (word,))
            self.pos += 1
            return ("ref", word)
        if token[0] == "num":
            n = int(token[1])
            if n < 1:
                raise RuleError("quantifier must be a positive integer")
            if not self._next_is_of():
                raise RuleError("syntax error: expected 'of' after number")
            self.pos += 2
            return self._quantifier(n, token[1])
        raise RuleError("syntax error: unexpected %r" % (token[0],))

    def _next_is_of(self):
        nxt = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else None
        return _is_keyword(nxt, "of")

    def _quantifier(self, n, raw):
        token = self.peek()
        if token is None or token[0] != "word":
            raise RuleError("syntax error: expected a pattern after 'of'")
        word = token[1]
        self.pos += 1
        star = self.peek() is not None and self.peek()[0] == "*"
        if word.lower() == "them" and not star:
            names = list(self.names)
        elif star and word.lower() != "them":
            # a name with a trailing '*': glob prefix, case-sensitive
            self.pos += 1
            names = [name for name in self.names if name.startswith(word)]
            if not names:
                raise RuleError("pattern %r* matches no selection" % (word,))
        elif word not in self.names:
            raise RuleError("unknown selection name: %r" % (word,))
        else:
            names = [word]
        if n is None:
            limit = len(names)
        else:
            if n < 1:
                raise RuleError("quantifier must be a positive integer")
            limit = n
        return ("quant", limit, names)


def parse_condition(text, names):
    if not isinstance(text, str):
        raise RuleError("condition must be a string")
    return _Parser(_tokenize(text), names).parse()


def evaluate(node, values):
    kind = node[0]
    if kind == "ref":
        return values[node[1]]
    if kind == "not":
        return not evaluate(node[1], values)
    if kind == "and":
        return evaluate(node[1], values) and evaluate(node[2], values)
    if kind == "or":
        return evaluate(node[1], values) or evaluate(node[2], values)
    if kind == "quant":
        # "N of PATTERN" means at least N selections match; "all of" and
        # "them" use the full pattern size as the limit.
        limit, names = node[1], node[2]
        matched = sum(1 for name in names if values.get(name))
        return matched >= limit
    raise RuleError("invalid condition node: %r" % (node,))