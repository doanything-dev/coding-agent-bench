import re

from .errors import RuleError
from .selection import compile_selection, matches_compiled


_TOKEN = re.compile(
    r"\s*(?:(?P<number>\d+)|(?P<lparen>\()|(?P<rparen>\))|(?P<name>[^()\s]+))"
)
_WORDS = {"not", "and", "or", "of", "all", "them"}


class _ConditionParser:
    def __init__(self, condition, selections):
        if not isinstance(condition, str):
            raise RuleError("condition must be a string")
        self.selections = selections
        self.tokens = self._tokenize(condition)
        self.position = 0

    @staticmethod
    def _tokenize(condition):
        tokens = []
        position = 0
        while position < len(condition):
            found = _TOKEN.match(condition, position)
            if found is None:
                raise RuleError(
                    f"invalid condition syntax at position {position}"
                )
            position = found.end()
            kind = found.lastgroup
            text = found.group(kind)
            if kind == "name" and text.casefold() in _WORDS:
                kind = "word"
            tokens.append((kind, text))
        return tokens

    def _peek(self):
        if self.position == len(self.tokens):
            return None, None
        return self.tokens[self.position]

    def _accept_word(self, word):
        kind, text = self._peek()
        if kind == "word" and text.casefold() == word:
            self.position += 1
            return True
        return False

    def parse(self):
        expression = self._parse_or()
        if self.position != len(self.tokens):
            _, text = self._peek()
            raise RuleError(f"unexpected token in condition: {text}")
        return expression

    def _parse_or(self):
        alternatives = [self._parse_and()]
        while self._accept_word("or"):
            alternatives.append(self._parse_and())
        if len(alternatives) == 1:
            return alternatives[0]
        return ("or", tuple(alternatives))

    def _parse_and(self):
        operands = [self._parse_not()]
        while self._accept_word("and"):
            operands.append(self._parse_not())
        if len(operands) == 1:
            return operands[0]
        return ("and", tuple(operands))

    def _parse_not(self):
        if self._accept_word("not"):
            return ("not", self._parse_not())
        return self._parse_primary()

    def _parse_primary(self):
        kind, text = self._peek()
        if kind == "lparen":
            self.position += 1
            expression = self._parse_or()
            if self._peek()[0] != "rparen":
                raise RuleError("unclosed parenthesis in condition")
            self.position += 1
            return expression

        if kind == "number":
            self.position += 1
            count = int(text)
            if count < 1 or not self._accept_word("of"):
                raise RuleError("invalid quantifier in condition")
            return self._parse_quantifier(count)

        if kind in ("name", "word"):
            self.position += 1
            lowered = text.casefold()
            if text in self.selections:
                return self._reference(text)
            if lowered == "all" and self._accept_word("of"):
                return self._parse_quantifier(None)
            if lowered in ("all", "them"):
                raise RuleError(f"invalid selection quantifier: {text}")
            return self._reference(text)
        raise RuleError("expected a selection in condition")

    def _reference(self, name):
        try:
            compiled = self.selections[name]
        except KeyError:
            raise RuleError(f"unknown selection: {name}") from None
        return ("selection", (compiled,))

    def _parse_quantifier(self, count):
        kind, pattern = self._peek()
        if kind not in ("name", "word"):
            raise RuleError("missing selection pattern in condition")
        self.position += 1

        if pattern == "them":
            names = list(self.selections)
        elif pattern.endswith("*"):
            names = [
                name for name in self.selections if name.startswith(pattern[:-1])
            ]
        else:
            # Reject a bare name as a quantifier pattern, even if a selection
            # with that name happens to exist.
            names = []
        if not names:
            raise RuleError(f"selection pattern matches no selection: {pattern}")

        compiled = tuple(self.selections[name] for name in names)
        if count is None:
            count = len(names)
        if pattern == "them" and count == len(names):
            return (
                "and",
                tuple(("selection", (item,)) for item in compiled),
            )
        if count == 1:
            return ("or", tuple(("selection", (item,)) for item in compiled))
        return ("at_least", count, compiled)


def _compile_condition(condition, selections):
    return _ConditionParser(condition, selections).parse()


def _evaluate(expression, event):
    operator = expression[0]
    if operator == "selection":
        return matches_compiled(expression[1][0], event)
    if operator == "not":
        return not _evaluate(expression[1], event)
    if operator == "and":
        return all(_evaluate(operand, event) for operand in expression[1])
    if operator == "or":
        return any(_evaluate(operand, event) for operand in expression[1])
    if operator == "at_least":
        _, count, selections = expression
        matches = 0
        for selection in selections:
            if matches_compiled(selection, event):
                matches += 1
                if matches >= count:
                    return True
        return False
    raise AssertionError("unknown condition node")


def _compile(rule):
    if not isinstance(rule, dict) or not isinstance(rule.get("detection"), dict):
        raise RuleError("rule detection must be a dict")
    detection = rule["detection"]
    if "condition" not in detection:
        raise RuleError("missing condition")

    selections = {}
    for name, selection in detection.items():
        if name == "condition":
            continue
        if not isinstance(name, str):
            raise RuleError("selection names must be strings")
        selections[name] = compile_selection(selection)
    condition = _compile_condition(detection["condition"], selections)
    return condition


def validate(rule):
    _compile(rule)


def match(rule, event):
    condition = _compile(rule)
    return _evaluate(condition, event)


def run(rule, events):
    condition = _compile(rule)
    threshold = rule.get("threshold")
    if threshold is None:
        return [
            {"title": rule["title"], "ts": event["ts"]}
            for event in events
            if _evaluate(condition, event)
        ]

    if not isinstance(threshold, dict):
        raise RuleError("threshold must be a dict")
    try:
        count = threshold["count"]
        seconds = threshold["seconds"]
        by = threshold["by"]
    except KeyError as exc:
        raise RuleError(f"missing threshold setting: {exc.args[0]}") from None
    if not isinstance(count, int) or isinstance(count, bool) or count < 1:
        raise RuleError("threshold count must be a positive integer")
    if not isinstance(seconds, int) or isinstance(seconds, bool) or seconds < 0:
        raise RuleError("threshold seconds must be a non-negative integer")

    groups = {}
    alerts = []
    for event in events:
        if not _evaluate(condition, event):
            continue
        if by not in event:
            continue
        key = event[by]
        timestamps = groups.get(key)
        if timestamps is None:
            timestamps = []
            groups[key] = timestamps
        timestamps.append(event["ts"])
        while timestamps and event["ts"] - timestamps[0] > seconds:
            timestamps.pop(0)
        if len(timestamps) >= count:
            alerts.append(
                {"title": rule["title"], "ts": event["ts"], "key": key}
            )
            timestamps.clear()
    return alerts
