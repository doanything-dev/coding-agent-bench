import re
from collections import deque

from .errors import RuleError
from .selection import compile_selection, matches


_TOKEN = re.compile(
    r"\s*(?:(?P<lparen>\()|(?P<rparen>\))|"
    r"(?P<number>[0-9]+)|(?P<name>[^\s()]+))"
)


def _is_operator(token, operator):
    return token[0] == "name" and token[1].lower() == operator


class _ConditionParser:
    def __init__(self, condition):
        self.tokens = []
        position = 0
        while position < len(condition):
            token = _TOKEN.match(condition, position)
            if token is None:
                if condition[position:].strip():
                    raise RuleError("condition syntax error")
                break
            self.tokens.append((token.lastgroup, token.group(token.lastgroup)))
            position = token.end()
        self.tokens.append(("end", ""))
        self.position = 0

    def peek(self, kind, text=None):
        current_kind, current_text = self.tokens[self.position]
        return current_kind == kind and (
            text is None
            or current_text == text
            or (kind == "name" and _is_operator(self.tokens[self.position], text))
        )

    def take(self):
        token = self.tokens[self.position]
        self.position += 1
        return token

    def parse(self):
        if self.peek("end"):
            raise RuleError("condition syntax error: empty condition")
        expression = self.parse_or()
        if not self.peek("end"):
            raise RuleError("condition syntax error")
        return expression

    def parse_or(self):
        left = self.parse_and()
        while self.peek("name", "or"):
            self.take()
            left = ("or", left, self.parse_and())
        return left

    def parse_and(self):
        left = self.parse_not()
        while self.peek("name", "and"):
            self.take()
            left = ("and", left, self.parse_not())
        return left

    def parse_not(self):
        if self.peek("name", "not"):
            self.take()
            return ("not", self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        if self.peek("lparen"):
            self.take()
            expression = self.parse_or()
            if not self.peek("rparen"):
                raise RuleError("condition syntax error: missing closing parenthesis")
            self.take()
            return expression
        if self.peek("name", "all"):
            self.take()
            return self.parse_quantifier(None)
        if self.peek("number"):
            count = int(self.take()[1])
            if count == 0:
                raise RuleError("selection count must be a positive integer")
            return self.parse_quantifier(count)
        if self.peek("name"):
            name = self.take()[1]
            return ("selection", name)
        raise RuleError("condition syntax error")

    def parse_quantifier(self, count):
        if not self.peek("name", "of"):
            raise RuleError("condition syntax error: expected 'of'")
        self.take()
        if not self.peek("name"):
            raise RuleError("condition syntax error: expected selection pattern")
        pattern = self.take()[1]
        if pattern != "them" and not pattern.endswith("*"):
            raise RuleError("invalid selection pattern")
        return ("count", count, pattern)


def _selection_names(condition, names):
    if isinstance(condition, str):
        return [condition]
    kind = condition[0]
    if kind == "selection":
        return [condition[1]]
    if kind == "not":
        return _selection_names(condition[1], names)
    if kind in {"and", "or"}:
        return (
            _selection_names(condition[1], names)
            + _selection_names(condition[2], names)
        )
    _, count, pattern = condition
    if pattern == "them":
        selected = names
    else:
        prefix = pattern[:-1]
        selected = [name for name in names if name.startswith(prefix)]
    if not selected:
        raise RuleError(f"selection pattern matches nothing: {pattern}")
    if count is not None and count > len(selected):
        raise RuleError("condition requires more selections than the pattern matches")
    return selected


def _evaluate(condition, event, selections):
    kind = condition[0]
    if kind == "selection":
        return matches(selections[condition[1]], event)
    if kind == "not":
        return not _evaluate(condition[1], event, selections)
    if kind == "and":
        return _evaluate(condition[1], event, selections) and _evaluate(
            condition[2], event, selections
        )
    if kind == "or":
        return _evaluate(condition[1], event, selections) or _evaluate(
            condition[2], event, selections
    )

    _, count, pattern = condition
    if pattern == "them":
        selected = selections.values()
    else:
        prefix = pattern[:-1]
        selected = (
            selection
            for name, selection in selections.items()
            if name.startswith(prefix)
        )
    matched = 0
    total = 0
    for selection in selected:
        total += 1
        if matches(selection, event):
            matched += 1
            if count is not None and matched >= count:
                return True
        elif count is None:
            return False
    return count is None and total > 0


def _compile(rule, validate_threshold=True):
    if not isinstance(rule, dict) or not isinstance(rule.get("detection"), dict):
        raise RuleError("a rule must contain a detection dict")
    detection = rule["detection"]
    if "condition" not in detection:
        raise RuleError("missing condition")

    condition = detection["condition"]
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    # Boolean operators are case-insensitive, while selection names and patterns
    # retain their original case.
    parsed = _ConditionParser(condition).parse()
    names = [name for name in detection if name != "condition"]
    selections = {name: compile_selection(detection[name]) for name in names}
    for name in _selection_names(parsed, names):
        if name not in selections:
            raise RuleError(f"unknown selection: {name}")

    threshold = rule.get("threshold") if validate_threshold else None
    if threshold is not None:
        if not isinstance(threshold, dict):
            raise RuleError("threshold must be a dict")
        if any(key not in threshold for key in ("count", "seconds", "by")):
            raise RuleError("threshold requires count, seconds, and by")
        if not isinstance(threshold["count"], int) or isinstance(threshold["count"], bool):
            raise RuleError("threshold count must be an integer")
        if threshold["count"] <= 0:
            raise RuleError("threshold count must be positive")
        if (
            isinstance(threshold["seconds"], bool)
            or not isinstance(threshold["seconds"], int)
            or threshold["seconds"] < 0
        ):
            raise RuleError("threshold seconds must be a non-negative integer")
        if not isinstance(threshold["by"], str):
            raise RuleError("threshold by field must be a string")

    return parsed, selections, threshold


def validate(rule):
    """Raise RuleError if the rule cannot be compiled."""
    _compile(rule)


def match(rule, event):
    """Return whether an event satisfies a rule, ignoring its threshold."""
    condition, selections, _ = _compile(rule, validate_threshold=False)
    return _evaluate(condition, event, selections)


def run(rule, events):
    """Return alerts for matching events in their input order."""
    condition, selections, threshold = _compile(rule)
    if threshold is None:
        return [
            {"title": rule["title"], "ts": event["ts"]}
            for event in events
            if _evaluate(condition, event, selections)
        ]

    groups = {}
    alerts = []
    for event in events:
        if not _evaluate(condition, event, selections):
            continue
        key_field = threshold["by"]
        if key_field not in event:
            continue
        key = event[key_field]
        try:
            timestamps = groups.get(key)
        except TypeError as exc:
            raise RuleError("threshold group values must be hashable") from exc
        if timestamps is None:
            timestamps = groups[key] = deque()
        timestamps.append(event["ts"])
        if len(timestamps) < threshold["count"]:
            continue
        if event["ts"] - timestamps[0] <= threshold["seconds"]:
            alerts.append(
                {"title": rule["title"], "ts": event["ts"], "key": key}
            )
            timestamps.clear()
        else:
            # Discard only the oldest event. A later group of `count` events
            # may still fit inside the window even if this one did not.
            timestamps.popleft()

    return alerts
