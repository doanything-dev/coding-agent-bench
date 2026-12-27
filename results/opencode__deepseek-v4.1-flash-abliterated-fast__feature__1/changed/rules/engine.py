from collections import deque

from .condition import evaluate, parse_condition
from .errors import RuleError
from .selection import matches, validate_selection


def _selection_names(detection):
    return [key for key in detection if key != "condition"]


def validate(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("missing condition")
    if "condition" not in detection:
        raise RuleError("missing condition")
    names = _selection_names(detection)
    for name in names:
        validate_selection(detection[name])
    parse_condition(detection["condition"], names)


def _prepare(rule):
    validate(rule)
    detection = rule["detection"]
    names = _selection_names(detection)
    ast = parse_condition(detection["condition"], names)
    return detection, ast


def _match_prepared(detection, ast, event):
    cache = {}

    def get_selection(name):
        if name not in cache:
            cache[name] = matches(detection[name], event)
        return cache[name]

    return evaluate(ast, get_selection)


def match(rule, event):
    detection, ast = _prepare(rule)
    return _match_prepared(detection, ast, event)


def run(rule, events):
    detection, ast = _prepare(rule)
    title = rule["title"]
    threshold = rule.get("threshold")

    if not threshold:
        return [
            {"title": title, "ts": event["ts"]}
            for event in events
            if _match_prepared(detection, ast, event)
        ]

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]
    groups = {}
    alerts = []

    for event in events:
        if not _match_prepared(detection, ast, event):
            continue
        if by not in event:
            continue
        key = event[by]
        ts = event["ts"]
        queue = groups.get(key)
        if queue is None:
            queue = deque()
            groups[key] = queue
        queue.append(ts)
        while queue and ts - queue[0] > seconds:
            queue.popleft()
        if len(queue) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            queue.clear()

    return alerts
