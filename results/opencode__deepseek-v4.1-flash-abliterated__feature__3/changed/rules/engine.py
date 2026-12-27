from collections import deque

from .condition import evaluate, parse_condition
from .errors import RuleError
from .selection import matches, validate_selection


def _detection(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("missing condition")
    if "condition" not in detection:
        raise RuleError("missing condition")
    return detection


def _selection_names(detection):
    return [key for key in detection if key != "condition"]


def validate(rule):
    detection = _detection(rule)
    names = _selection_names(detection)
    for name in names:
        validate_selection(detection[name])
    parse_condition(detection["condition"], names)


def _match_with_ast(detection, ast, event):
    cache = {}

    def get_value(name):
        if name not in cache:
            cache[name] = matches(detection[name], event)
        return cache[name]

    return evaluate(ast, get_value)


def match(rule, event):
    validate(rule)
    detection = rule["detection"]
    names = _selection_names(detection)
    ast = parse_condition(detection["condition"], names)
    return _match_with_ast(detection, ast, event)


def run(rule, events):
    validate(rule)
    detection = rule["detection"]
    names = _selection_names(detection)
    ast = parse_condition(detection["condition"], names)
    title = rule.get("title")
    threshold = rule.get("threshold")

    if threshold is None:
        alerts = []
        for event in events:
            if _match_with_ast(detection, ast, event):
                alerts.append({"title": title, "ts": event["ts"]})
        return alerts

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]
    groups = {}
    alerts = []
    for event in events:
        if not _match_with_ast(detection, ast, event):
            continue
        if by not in event:
            continue
        key = event[by]
        group_key = (type(key), key)
        dq = groups.setdefault(group_key, deque())
        ts = event["ts"]
        dq.append(ts)
        cutoff = ts - seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            dq.clear()
    return alerts
