"""Rule validation, condition evaluation and the thresholded run loop."""

import re

from .errors import RuleError
from .selection import compile_selection

_TOKEN = re.compile(r"\(|\)|[^\s()]+")


class _Condition:
    """Recursive-descent parser producing a predicate on events."""

    def __init__(self, tokens, selections):
        self.tokens = tokens
        self.pos = 0
        self.selections = selections

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        token = self.peek()
        self.pos += 1
        return token

    def parse(self):
        if not self.tokens:
            raise RuleError("empty condition")
        node = self.or_expr()
        if self.peek() is not None:
            raise RuleError(f"unexpected {self.peek()!r} in condition")
        return node

    def or_expr(self):
        node = self.and_expr()
        while self.peek() is not None and self.peek().lower() == "or":
            self.take()
            left, right = node, self.and_expr()
            node = lambda event, l=left, r=right: l(event) or r(event)
        return node

    def and_expr(self):
        node = self.unary()
        while self.peek() is not None and self.peek().lower() == "and":
            self.take()
            left, right = node, self.unary()
            node = lambda event, l=left, r=right: l(event) and r(event)
        return node

    def unary(self):
        token = self.peek()
        if token is None:
            raise RuleError("condition ends unexpectedly")
        if token == "(":
            self.take()
            node = self.or_expr()
            if self.take() != ")":
                raise RuleError("missing ) in condition")
            return node
        if token.lower() == "not":
            self.take()
            inner = self.unary()
            return lambda event, i=inner: not i(event)
        if token.isascii() and token.isdigit():
            return self.count_expr()
        if token.lower() in ("and", "or", "of") or token in ("(", ")"):
            raise RuleError(f"unexpected {token!r} in condition")
        if token.lower() == "all" and self._lookahead().lower() == "of":
            return self.count_expr()
        self.take()
        if token not in self.selections:
            raise RuleError(f"unknown selection {token!r}")
        return self.selections[token]

    def _lookahead(self):
        """The token after the current one, if any."""
        if self.pos + 1 < len(self.tokens):
            return self.tokens[self.pos + 1]
        return ""

    def count_expr(self):
        count_token, of_token, pattern = self.take(), self.take(), self.take()
        if of_token is None or of_token.lower() != "of" or pattern is None:
            raise RuleError(f"malformed {count_token!r} of ... in condition")
        names = self.pattern_names(pattern)
        if count_token.lower() == "all":
            count = len(names)
        else:
            if not (count_token.isascii() and count_token.isdigit()):
                raise RuleError(f"bad count {count_token!r} in condition")
            count = int(count_token)
            if count < 1:
                raise RuleError(f"count must be positive, got {count_token!r}")
        return lambda event: (
            sum(1 for name in names if self.selections[name](event)) >= count
        )

    def pattern_names(self, pattern):
        if pattern.lower() == "them":
            names = list(self.selections)
        elif pattern.endswith("*"):
            prefix = pattern[:-1]
            names = [n for n in self.selections if n.startswith(prefix)]
        else:
            raise RuleError(f"bad pattern {pattern!r} in condition")
        if not names:
            raise RuleError(f"pattern {pattern!r} matches no selection")
        return names


def _compile(rule):
    if not isinstance(rule, dict):
        raise RuleError("a rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")
    selections = {
        name: compile_selection(sel)
        for name, sel in detection.items()
        if name != "condition"
    }
    condition = detection["condition"]
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    return _Condition(_TOKEN.findall(condition), selections).parse()


def validate(rule):
    _compile(rule)


def match(rule, event):
    return bool(_compile(rule)(event))


def run(rule, events):
    evaluate = _compile(rule)
    threshold = rule.get("threshold")
    if threshold is None:
        return [
            {"title": rule["title"], "ts": event["ts"]}
            for event in events
            if evaluate(event)
        ]

    by, count, seconds = threshold["by"], threshold["count"], threshold["seconds"]
    pending = {}
    alerts = []
    for event in events:
        if not evaluate(event) or by not in event:
            continue
        # Group by the value as it is in the event; "22" and 22 stay apart.
        key = (type(event[by]), event[by])
        window = pending.setdefault(key, [])
        window.append(event["ts"])
        while event["ts"] - window[0] > seconds:
            window.pop(0)
        if len(window) >= count:
            alerts.append(
                {"title": rule["title"], "ts": event["ts"], "key": event[by]}
            )
            pending[key] = []
    return alerts
