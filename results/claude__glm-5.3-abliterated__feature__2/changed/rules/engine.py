from collections import deque

from .condition import evaluate, parse_condition
from .errors import RuleError
from .selection import matches, validate_selection


def _prepare(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")
    condition = detection["condition"]
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    selections = {
        name: selection
        for name, selection in detection.items()
        if name != "condition"
    }
    for selection in selections.values():
        validate_selection(selection)
    ast = parse_condition(condition, selections.keys())
    return ast, selections


def _event_matches(ast, selections, event):
    cache = {}

    def lookup(name):
        if name not in cache:
            cache[name] = matches(selections[name], event)
        return cache[name]

    return evaluate(ast, lookup)


def validate(rule):
    _prepare(rule)


def match(rule, event):
    ast, selections = _prepare(rule)
    return _event_matches(ast, selections, event)


def run(rule, events):
    ast, selections = _prepare(rule)
    title = rule.get("title")
    threshold = rule.get("threshold")
    alerts = []

    if not threshold:
        for event in events:
            if _event_matches(ast, selections, event):
                alerts.append({"title": title, "ts": event["ts"]})
        return alerts

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold.get("by")
    windows = {}

    for event in events:
        if by is not None and by not in event:
            continue
        if not _event_matches(ast, selections, event):
            continue
        key = event[by] if by is not None else None
        ts = event["ts"]
        window = windows.setdefault(key, deque())
        window.append(ts)
        while window and ts - window[0] > seconds:
            window.popleft()
        if len(window) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            window.clear()

    return alerts
