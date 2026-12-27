from collections import deque

from .condition import compile_condition
from .errors import RuleError
from .selection import compile_selection


def _compile(rule):
    """Compile a rule into (selection_predicates, condition_predicate)."""
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")
    condition = detection["condition"]
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    names = [name for name in detection if name != "condition"]
    selections = {name: compile_selection(detection[name]) for name in names}
    condition_fn = compile_condition(condition, names)
    return selections, condition_fn


def validate(rule):
    _compile(rule)


def match(rule, event):
    selections, condition_fn = _compile(rule)
    return _matches_compiled(selections, condition_fn, event)


def _matches_compiled(selections, condition_fn, event):
    cache = {}

    def lookup(name):
        if name not in cache:
            cache[name] = selections[name](event)
        return cache[name]

    return bool(condition_fn(lookup))


def run(rule, events):
    selections, condition_fn = _compile(rule)
    threshold = rule.get("threshold")
    if threshold is None:
        return [
            {"title": rule["title"], "ts": event["ts"]}
            for event in events
            if _matches_compiled(selections, condition_fn, event)
        ]

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold.get("by")
    groups = {}
    alerts = []
    for event in events:
        if not _matches_compiled(selections, condition_fn, event):
            continue
        if by is None:
            key = None
        else:
            if by not in event:
                continue
            key = event[by]
        timestamps = groups.setdefault(key, deque())
        ts = event["ts"]
        timestamps.append(ts)
        while timestamps and ts - timestamps[0] > seconds:
            timestamps.popleft()
        if len(timestamps) >= count:
            alerts.append({"title": rule["title"], "ts": ts, "key": key})
            groups[key] = deque()
    return alerts
