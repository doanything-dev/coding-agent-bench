from collections import deque

from .condition import compile_condition, evaluate
from .errors import RuleError
from .selection import validate_selection


def _compile(rule):
    if not isinstance(rule, dict) or not isinstance(rule.get("detection"), dict):
        raise RuleError("rule detection must be a dict")
    detection = rule["detection"]
    if "condition" not in detection:
        raise RuleError("missing condition")

    selections = {name: value for name, value in detection.items() if name != "condition"}
    for selection in selections.values():
        validate_selection(selection)
    return selections, compile_condition(detection["condition"], selections)


def validate(rule):
    _compile(rule)


def match(rule, event):
    selections, condition = _compile(rule)
    return evaluate(condition, selections, event)


def run(rule, events):
    selections, condition = _compile(rule)
    threshold = rule.get("threshold")
    alerts = []
    groups = {}

    for event in events:
        if not evaluate(condition, selections, event):
            continue
        if threshold is None:
            alerts.append({"title": rule["title"], "ts": event["ts"]})
            continue

        by = threshold["by"]
        if by not in event:
            continue
        key = event[by]
        window = groups.setdefault(key, deque())
        window.append(event["ts"])
        while window and window[-1] - window[0] > threshold["seconds"]:
            window.popleft()
        if len(window) >= threshold["count"]:
            alerts.append({"title": rule["title"], "ts": event["ts"], "key": key})
            window.clear()

    return alerts
