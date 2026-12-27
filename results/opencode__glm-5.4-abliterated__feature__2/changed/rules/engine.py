"""Public entry points: ``validate``, ``match`` and ``run``."""

from .condition import evaluate, parse
from .errors import RuleError
from .selection import compile_selection


def _compile(rule):
    """Validate a rule and return ``(condition tree, compiled selections)``."""
    detection = rule.get("detection") if isinstance(rule, dict) else None
    if not isinstance(detection, dict):
        raise RuleError("missing condition")
    if "condition" not in detection:
        raise RuleError("missing condition")
    selections = {
        name: compile_selection(selection)
        for name, selection in detection.items()
        if name != "condition"
    }
    tree = parse(detection["condition"], selections)
    return tree, selections


def _matches(tree, selections, event):
    results = {name: selection.matches(event) for name, selection in selections.items()}
    return evaluate(tree, results)


def validate(rule):
    """Raise ``RuleError`` if the rule is invalid."""
    _compile(rule)


def match(rule, event):
    """Return whether ``event`` matches ``rule`` (thresholds are ignored)."""
    tree, selections = _compile(rule)
    return _matches(tree, selections, event)


def run(rule, events):
    """Return the alerts raised by ``rule`` for ``events``, in input order."""
    tree, selections = _compile(rule)
    threshold = rule.get("threshold") if isinstance(rule, dict) else None
    if threshold is None:
        return [
            {"title": rule["title"], "ts": event["ts"]}
            for event in events
            if _matches(tree, selections, event)
        ]
    return _run_threshold(rule, events, threshold, tree, selections)


def _run_threshold(rule, events, threshold, tree, selections):
    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]
    windows = {}
    alerts = []
    for event in events:
        if not _matches(tree, selections, event):
            continue
        if by not in event:
            continue
        key = event[by]
        ts = event["ts"]
        window = windows.setdefault(key, [])
        window[:] = [t for t in window if ts - t <= seconds]
        window.append(ts)
        if len(window) >= count:
            alerts.append({"title": rule["title"], "ts": ts, "key": key})
            window.clear()
    return alerts
