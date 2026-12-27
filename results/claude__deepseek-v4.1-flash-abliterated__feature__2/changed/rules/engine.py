from collections import deque

from .condition import compile_condition, evaluate
from .errors import RuleError
from .selection import compile_selection


def _compile(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")
    condition = detection["condition"]
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")

    selection_names = [name for name in detection if name != "condition"]
    compiled = {}
    for name in selection_names:
        compiled[name] = compile_selection(detection[name])

    ast = compile_condition(condition, selection_names)
    return rule, compiled, ast


def validate(rule):
    _compile(rule)


def match(rule, event):
    _, compiled, ast = _compile(rule)
    results = {name: fn(event) for name, fn in compiled.items()}
    return evaluate(ast, results)


def _run_threshold(rule, compiled, ast, threshold, events):
    try:
        count = threshold["count"]
        seconds = threshold["seconds"]
        by = threshold["by"]
    except (KeyError, TypeError):
        raise RuleError("invalid threshold")
    if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
        raise RuleError("threshold count must be a positive integer")

    title = rule.get("title")
    groups = {}
    alerts = []
    for event in events:
        results = {name: fn(event) for name, fn in compiled.items()}
        if not evaluate(ast, results):
            continue
        if by not in event:
            continue
        key = event[by]
        ts = event["ts"]
        window = groups.setdefault(key, deque())
        window.append(ts)
        while window and window[0] < ts - seconds:
            window.popleft()
        if len(window) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            window.clear()
    return alerts


def run(rule, events):
    rule, compiled, ast = _compile(rule)
    threshold = rule.get("threshold")
    if threshold is not None:
        return _run_threshold(rule, compiled, ast, threshold, events)

    title = rule.get("title")
    alerts = []
    for event in events:
        results = {name: fn(event) for name, fn in compiled.items()}
        if evaluate(ast, results):
            alerts.append({"title": title, "ts": event["ts"]})
    return alerts
