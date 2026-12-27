"""Rule validation, matching and running."""

from collections import deque

from .condition import evaluate, parse_condition
from .errors import RuleError
from .selection import matches, validate_selection


class _CompiledRule:
    def __init__(self, title, selections, condition):
        self.title = title
        self.selections = selections
        self.condition = condition

    def event_matches(self, event):
        values = {
            name: matches(selection, event)
            for name, selection in self.selections.items()
        }
        return evaluate(self.condition, values)


def _compile(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")

    selections = {
        name: value for name, value in detection.items() if name != "condition"
    }
    for selection in selections.values():
        validate_selection(selection)

    condition = parse_condition(detection["condition"], set(selections))
    return _CompiledRule(rule.get("title"), selections, condition)


def validate(rule):
    _compile(rule)


def match(rule, event):
    compiled = _compile(rule)
    return compiled.event_matches(event)


def run(rule, events):
    compiled = _compile(rule)
    threshold = rule.get("threshold")

    if threshold is None:
        return [
            {"title": compiled.title, "ts": event["ts"]}
            for event in events
            if compiled.event_matches(event)
        ]

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]

    groups = {}
    alerts = []
    for event in events:
        if not compiled.event_matches(event):
            continue
        if by not in event:
            continue
        key = event[by]
        ts = event["ts"]
        window = groups.get(key)
        if window is None:
            window = deque()
            groups[key] = window
        window.append(ts)
        while window and ts - window[0] > seconds:
            window.popleft()
        if len(window) >= count:
            alerts.append(
                {"title": compiled.title, "ts": ts, "key": key}
            )
            window.clear()
    return alerts
