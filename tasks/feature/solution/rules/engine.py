from collections import defaultdict, deque

from .condition import compile_condition
from .errors import RuleError
from .selection import compile_selection


def _compile(rule):
    detection = rule.get("detection") or {}
    if "condition" not in detection:
        raise RuleError("missing condition")
    sels = {k: compile_selection(v) for k, v in detection.items() if k != "condition"}
    cond = compile_condition(detection["condition"], sels)
    return lambda e: bool(cond({k: s(e) for k, s in sels.items()}))


def validate(rule):
    _compile(rule)


def match(rule, event):
    return _compile(rule)(event)


def run(rule, events):
    test = _compile(rule)
    th = rule.get("threshold")
    groups = defaultdict(deque)
    alerts = []
    for e in events:
        if not test(e):
            continue
        if not th:
            alerts.append({"title": rule["title"], "ts": e["ts"]})
            continue
        key = e.get(th["by"])
        if key is None:
            continue
        g = groups[key]
        g.append(e["ts"])
        while g[-1] - g[0] > th["seconds"]:
            g.popleft()
        if len(g) >= th["count"]:
            alerts.append({"title": rule["title"], "ts": e["ts"], "key": key})
            g.clear()
    return alerts
