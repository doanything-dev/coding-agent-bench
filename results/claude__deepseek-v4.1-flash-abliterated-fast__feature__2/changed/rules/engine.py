from collections import deque

from .condition import evaluate, parse_condition
from .errors import RuleError
from .selection import compile_selection, matches


def _compile(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("missing condition")
    if "condition" not in detection:
        raise RuleError("missing condition")

    names = [key for key in detection if key != "condition"]
    selections = {}
    for name in names:
        selections[name] = compile_selection(detection[name])

    tree = parse_condition(detection["condition"], names)
    return selections, tree


def _evaluate_event(compiled, event):
    selections, tree = compiled
    results = {
        name: matches(selection, event)
        for name, selection in selections.items()
    }
    return evaluate(tree, results)


def validate(rule):
    _compile(rule)


def match(rule, event):
    return _evaluate_event(_compile(rule), event)


def run(rule, events):
    compiled = _compile(rule)
    title = rule.get("title")
    threshold = rule.get("threshold")

    if threshold is None:
        alerts = []
        for event in events:
            if _evaluate_event(compiled, event):
                alerts.append({"title": title, "ts": event["ts"]})
        return alerts

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold.get("by")

    groups = {}
    alerts = []

    for event in events:
        if by is not None and by not in event:
            continue
        if not _evaluate_event(compiled, event):
            continue

        key = event.get(by) if by is not None else None
        ts = event["ts"]

        window = groups.get(key)
        if window is None:
            window = deque()
            groups[key] = window

        window.append(ts)
        while window and ts - window[0] > seconds:
            window.popleft()

        if count > 0 and len(window) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            window.clear()

    return alerts
