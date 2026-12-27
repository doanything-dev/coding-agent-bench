from collections import deque

from .condition import compile_condition
from .errors import RuleError
from .selection import compile_selection


def _compile(rule):
    """Compile a rule into ``test(event) -> bool``, raising RuleError if it is invalid."""
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")
    selections = {
        name: compile_selection(selection)
        for name, selection in detection.items()
        if name != "condition"
    }
    return compile_condition(detection["condition"], selections)


def validate(rule):
    _compile(rule)


def match(rule, event):
    return _compile(rule)(event)


def _run_threshold(rule, test, events):
    threshold = rule["threshold"]
    count, seconds, by = threshold["count"], threshold["seconds"], threshold["by"]
    windows = {}  # group value -> timestamps of the matching events since the last alert
    alerts = []
    for event in events:
        key = event.get(by)
        if key is None or not test(event):
            continue
        window = windows.setdefault(key, deque())
        window.append(event["ts"])
        # Drop the events too old to share a window with the one just seen. As
        # timestamps never decrease, they can never be part of a window again.
        while event["ts"] - window[0] > seconds:
            window.popleft()
        if len(window) >= count:
            alerts.append({"title": rule["title"], "ts": event["ts"], "key": key})
            window.clear()
    return alerts


def run(rule, events):
    test = _compile(rule)
    if "threshold" in rule:
        return _run_threshold(rule, test, events)
    return [{"title": rule["title"], "ts": event["ts"]} for event in events if test(event)]
