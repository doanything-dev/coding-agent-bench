"""Rule engine: validate, match and run rules.  See SPEC.md."""

from collections import deque

from . import condition as _condition
from . import selection as _selection
from .errors import RuleError

__all__ = ["match", "run", "validate"]


class _CompiledRule:
    """A validated rule: compiled selections plus a parsed condition."""

    def __init__(self, rule):
        if not isinstance(rule, dict):
            raise RuleError("rule must be a dict")
        detection = rule.get("detection")
        if not isinstance(detection, dict):
            raise RuleError("missing condition")
        if "condition" not in detection:
            raise RuleError("missing condition")

        self.selections = {}
        for name, sel in detection.items():
            if name == "condition":
                continue
            self.selections[name] = _selection.compile_selection(sel)

        text = detection["condition"]
        self.node = _condition.parse_condition(text, self.selections)

        self.threshold = rule.get("threshold")
        if self.threshold is not None:
            self._check_threshold(self.threshold)

    @staticmethod
    def _check_threshold(threshold):
        if not isinstance(threshold, dict):
            raise RuleError("threshold must be a dict")
        if "count" in threshold:
            count = threshold["count"]
            if not isinstance(count, int) or isinstance(count, bool) or count < 1:
                raise RuleError("threshold count must be a positive integer")
        if "seconds" in threshold:
            seconds = threshold["seconds"]
            if not isinstance(seconds, (int, float)) or isinstance(seconds, bool):
                raise RuleError("threshold seconds must be a number")
        if "by" in threshold and not isinstance(threshold["by"], str):
            raise RuleError("threshold by must be a field name")

    def matches(self, event):
        return self._eval(self.node, event)

    def _eval(self, node, event):
        kind = node[0]
        if kind == "sel":
            compiled = self.selections[node[1]]
            return _selection.compiled_matches(compiled, event)
        if kind == "not":
            return not self._eval(node[1], event)
        if kind == "and":
            return all(self._eval(child, event) for child in node[1])
        if kind == "or":
            return any(self._eval(child, event) for child in node[1])
        if kind == "of":
            _, count, names = node
            matched = 0
            for name in names:
                if self._eval(("sel", name), event):
                    matched += 1
                    if matched >= count:
                        return True
            return False
        raise RuleError("invalid condition syntax")  # pragma: no cover


def validate(rule):
    """Raise :class:`RuleError` if ``rule`` is not a valid rule."""
    _CompiledRule(rule)


def match(rule, event):
    """Return True if the rule's detection matches ``event`` (threshold ignored)."""
    return _CompiledRule(rule).matches(event)


def run(rule, events):
    """Return the alerts for ``events`` in input order."""
    compiled = _CompiledRule(rule)
    title = rule["title"]
    threshold = compiled.threshold

    if threshold is None:
        return [
            {"title": title, "ts": event["ts"]}
            for event in events
            if compiled.matches(event)
        ]

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold.get("by")
    alerts = []
    groups = {}
    for event in events:
        if not compiled.matches(event):
            continue
        if by is None:
            key = None  # no grouping field: one global group
        else:
            if by not in event:
                continue  # events without the grouping field are ignored
            key = event[by]
        ts = event["ts"]
        window = groups.setdefault(key, deque())
        window.append(ts)
        while len(window) > count:
            window.popleft()
        if len(window) == count and window[-1] - window[0] <= seconds:
            alerts.append({"title": title, "ts": ts, "key": key})
            window.clear()  # the group starts again from zero
    return alerts
