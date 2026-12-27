"""Condition parsing and evaluation."""

from .errors import RuleError

_KEYWORDS = {"and", "or", "not", "of", "them", "all"}


def _tokenize(condition):
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    tokens = []
    i = 0
    n = len(condition)
    while i < n:
        ch = condition[i]
        if ch.isspace():
            i += 1
        elif ch == "(":
            tokens.append(("LP", ch))
            i += 1
        elif ch == ")":
            tokens.append(("RP", ch))
            i += 1
        elif ch == "*":
            tokens.append(("STAR", ch))
            i += 1
        else:
            j = i
            while j < n and not condition[j].isspace() and condition[j] not in "()*":
                j += 1
            tokens.append(("WORD", condition[i:j]))
            i = j
    return tokens


def _is_positive_int(word):
    return word.isdigit() and int(word) > 0


class _Parser:
    def __init__(self, tokens, names):
        self.tokens = tokens
        self.pos = 0
        self.names = names
        self.name_list = sorted(names)

    def _peek(self, offset=0):
        idx = self.pos + offset
        if idx < len(self.tokens):
            return self.tokens[idx]
        return None

    def _advance(self):
        tok = self._peek()
        if tok is None:
            raise RuleError("unexpected end of condition")
        self.pos += 1
        return tok

    def _peek_word_lower(self, offset=0):
        tok = self._peek(offset)
        if tok is not None and tok[0] == "WORD":
            return tok[1].lower()
        return None

    def parse(self):
        if not self.tokens:
            raise RuleError("empty condition")
        node = self._parse_or()
        if self.pos != len(self.tokens):
            raise RuleError("unexpected token in condition: %s" % (self._peek()[1],))
        return node

    def _parse_or(self):
        node = self._parse_and()
        while self._peek_word_lower() == "or":
            self._advance()
            right = self._parse_and()
            node = ("or", node, right)
        return node

    def _parse_and(self):
        node = self._parse_not()
        while self._peek_word_lower() == "and":
            self._advance()
            right = self._parse_not()
            node = ("and", node, right)
        return node

    def _parse_not(self):
        if self._peek_word_lower() == "not":
            self._advance()
            return ("not", self._parse_not())
        return self._parse_primary()

    def _parse_primary(self):
        tok = self._peek()
        if tok is None:
            raise RuleError("unexpected end of condition")

        if tok[0] == "LP":
            self._advance()
            node = self._parse_or()
            closing = self._peek()
            if closing is None or closing[0] != "RP":
                raise RuleError("missing closing parenthesis")
            self._advance()
            return node

        if tok[0] == "WORD":
            word = tok[1]
            if word.lower() == "all" and self._peek_word_lower(1) == "of":
                return self._parse_quantifier()
            if _is_positive_int(word) and self._peek_word_lower(1) == "of":
                return self._parse_quantifier()
            if word.isdigit() and int(word) == 0:
                if self._peek_word_lower(1) == "of":
                    raise RuleError("threshold must be a positive integer")
            if word not in self.names:
                raise RuleError("unknown selection: %s" % word)
            self._advance()
            return ("sel", word)

        raise RuleError("unexpected token in condition: %s" % (tok[1],))

    def _parse_quantifier(self):
        word = self._advance()[1]
        if word.lower() == "all":
            minimum = None
        else:
            minimum = int(word)
            if minimum <= 0:
                raise RuleError("threshold must be a positive integer")
        of_tok = self._peek()
        if of_tok is None or of_tok[0] != "WORD" or of_tok[1].lower() != "of":
            raise RuleError("expected 'of' in quantifier")
        self._advance()

        matched = self._parse_pattern()
        if not matched:
            raise RuleError("pattern matches no selection")
        return ("quant", minimum, matched)

    def _parse_pattern(self):
        tok = self._peek()
        if tok is None:
            raise RuleError("expected pattern after 'of'")

        if tok[0] == "WORD":
            word = tok[1]
            nxt = self._peek(1)
            if word.lower() == "them" and not (nxt is not None and nxt[0] == "STAR"):
                self._advance()
                return list(self.name_list)
            self._advance()
            if nxt is None or nxt[0] != "STAR":
                raise RuleError("pattern must end with '*'")
            self._advance()
            prefix = word
            if not prefix:
                raise RuleError("invalid pattern")
            return [name for name in self.name_list if name.startswith(prefix)]

        if tok[0] == "STAR":
            self._advance()
            return list(self.name_list)

        raise RuleError("expected pattern after 'of'")


def parse_condition(condition, names):
    """Parse a condition against the set of selection names."""
    return _Parser(_tokenize(condition), names).parse()


def evaluate(node, values):
    """Evaluate a parsed condition with mapping name -> bool."""
    kind = node[0]
    if kind == "sel":
        return values[node[1]]
    if kind == "not":
        return not evaluate(node[1], values)
    if kind == "and":
        return evaluate(node[1], values) and evaluate(node[2], values)
    if kind == "or":
        return evaluate(node[1], values) or evaluate(node[2], values)
    if kind == "quant":
        minimum, matched = node[1], node[2]
        count = sum(1 for name in matched if values[name])
        if minimum is None:
            return count == len(matched)
        return count >= minimum
    raise RuleError("invalid condition node")
