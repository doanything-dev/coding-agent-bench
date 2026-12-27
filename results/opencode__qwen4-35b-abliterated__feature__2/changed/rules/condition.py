from .errors import RuleError


def tokenize(condition):
    """Split a condition string into tokens: words, numbers and parentheses."""
    tokens = []
    i, n = 0, len(condition)
    while i < n:
        ch = condition[i]
        if ch.isspace():
            i += 1
        elif ch in "()":
            tokens.append(ch)
            i += 1
        else:
            j = i
            while j < n and not condition[j].isspace() and condition[j] not in "()":
                j += 1
            tokens.append(condition[i:j])
            i = j
    return tokens


class _Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def parse(self):
        node = self.parse_or()
        if self.pos != len(self.tokens):
            raise RuleError(f"syntax error in condition near {self.tokens[self.pos]!r}")
        return node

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
        if self.peek() is not None and self.peek().lower() == "not":
            self.pos += 1
            return ("not", self.parse_not())
        return self.parse_atom()

    def parse_atom(self):
        tok = self.peek()
        if tok is None:
            raise RuleError("unexpected end of condition")
        if tok == "(":
            self.pos += 1
            node = self.parse_or()
            if self.peek() != ")":
                raise RuleError("missing closing parenthesis")
            self.pos += 1
            return node
        self.pos += 1
        nxt = self.peek()
        # "<positive integer> of <pattern>"
        if tok.isdigit() and nxt is not None and nxt.lower() == "of":
            self.pos += 1
            return ("count", self._parse_pattern(), int(tok))
        # "all of <pattern>"
        if tok.lower() == "all" and nxt is not None and nxt.lower() == "of":
            self.pos += 1
            return ("count", self._parse_pattern(), "all")
        return ("name", tok)

    def _parse_pattern(self):
        tok = self.peek()
        if tok is None:
            raise RuleError("missing pattern after 'of'")
        self.pos += 1
        return tok


def resolve_pattern(pattern, names):
    """Resolve ``them`` or ``prefix*`` to the list of matching selection names.

    Raises ``RuleError`` for an invalid pattern or one that matches nothing.
    """
    if pattern.lower() == "them":
        return list(names)
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        return [n for n in names if n.startswith(prefix)]
    raise RuleError(f"invalid pattern: {pattern!r}")


def parse_condition(condition, names):
    """Parse and check a condition string against the known selection names."""
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    tokens = tokenize(condition)
    if not tokens:
        raise RuleError("empty condition")
    node = _Parser(tokens).parse()
    _check_names(node, names)
    return node


def _check_names(node, names):
    kind = node[0]
    if kind == "name":
        if node[1] not in names:
            raise RuleError(f"unknown selection: {node[1]!r}")
    elif kind == "not":
        _check_names(node[1], names)
    elif kind in ("and", "or"):
        _check_names(node[1], names)
        _check_names(node[2], names)
    elif kind == "count":
        pattern_names = resolve_pattern(node[1], names)
        if not pattern_names:
            raise RuleError(f"pattern {node[1]!r} matches no selection")
    else:  # pragma: no cover - defensive
        raise RuleError(f"invalid condition node: {node!r}")


def eval_condition(node, names, selection_matches):
    """Evaluate a parsed condition; ``selection_matches(name)`` says whether
    that selection matches the event."""
    kind = node[0]
    if kind == "name":
        return bool(selection_matches(node[1]))
    if kind == "not":
        return not eval_condition(node[1], names, selection_matches)
    if kind == "and":
        return (
            eval_condition(node[1], names, selection_matches)
            and eval_condition(node[2], names, selection_matches)
        )
    if kind == "or":
        return (
            eval_condition(node[1], names, selection_matches)
            or eval_condition(node[2], names, selection_matches)
        )
    if kind == "count":
        pattern_names = resolve_pattern(node[1], names)
        hits = sum(1 for n in pattern_names if selection_matches(n))
        threshold = node[2]
        if threshold == "all":
            return hits == len(pattern_names)
        return hits >= threshold
    raise RuleError(f"invalid condition node: {node!r}")  # pragma: no cover
