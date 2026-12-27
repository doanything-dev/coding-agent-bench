from .condition import compile_condition, evaluate
from .errors import RuleError
from .selection import compile_selection


def _compile(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("missing condition")
    if "condition" not in detection:
        raise RuleError("missing condition")
    condition = detection["condition"]

    names = [k for k in detection.keys() if k != "condition"]
    compiled = {}
    for name in names:
        compiled[name] = compile_selection(detection[name])
    ast = compile_condition(condition, names)
    return compiled, ast


def validate(rule):
    _compile(rule)


def _matches_event(compiled, ast, event):
    values = {name: pred(event) for name, pred in compiled.items()}
    return evaluate(ast, values)


def match(rule, event):
    compiled, ast = _compile(rule)
    return bool(_matches_event(compiled, ast, event))


def run(rule, events):
    compiled, ast = _compile(rule)
    title = rule["title"]
    threshold = rule.get("threshold")

    alerts = []
    if threshold is None:
        for event in events:
            if _matches_event(compiled, ast, event):
                alerts.append({"title": title, "ts": event["ts"]})
        return alerts

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]

    groups = {}  # key value -> list of ts of matching events
    for event in events:
        if not _matches_event(compiled, ast, event):
            continue
        if by not in event:
            continue
        key = event[by]
        ts = event["ts"]
        history = groups.setdefault(key, [])
        # Keep only events still within the window of the current event.
        history = [t for t in history if ts - t <= seconds]
        history.append(ts)
        if len(history) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            groups[key] = []
        else:
            groups[key] = history
    return alerts
