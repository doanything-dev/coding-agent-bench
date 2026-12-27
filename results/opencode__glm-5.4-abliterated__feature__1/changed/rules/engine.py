"""Public entry points of the rule engine: validate, match and run."""

from .condition import evaluate, parse_condition
from .errors import RuleError
from .selection import build_selection, selection_matches


def _compile(rule):
    """Validate ``rule`` and return (condition tree, {name: compiled selection})."""
    if not isinstance(rule, dict):
        raise RuleError(f"rule must be a dict: {rule!r}")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("missing condition")
    condition = detection.get("condition")
    if condition is None:
        raise RuleError("missing condition")
    if not isinstance(condition, str):
        raise RuleError(f"condition must be a string: {condition!r}")
    names = []
    for name in detection:
        if name == "condition":
            continue
        if not isinstance(name, str):
            raise RuleError(f"invalid selection name: {name!r}")
        names.append(name)
    selections = {name: build_selection(detection[name]) for name in names}
    tree = parse_condition(condition, frozenset(names))
    return tree, selections


def validate(rule):
    """Raise RuleError if the rule is invalid."""
    _compile(rule)


def _matches(tree, selections, event):
    matched = {name for name, built in selections.items() if selection_matches(built, event)}
    return evaluate(tree, matched)


def match(rule, event):
    """Return whether ``event`` matches ``rule``; ``threshold`` is ignored."""
    tree, selections = _compile(rule)
    return _matches(tree, selections, event)


def run(rule, events):
    """Return the alerts raised by ``rule`` for ``events`` in input order."""
    tree, selections = _compile(rule)
    threshold = rule.get("threshold")
    if threshold is None:
        return [
            {"title": rule["title"], "ts": event["ts"]}
            for event in events
            if _matches(tree, selections, event)
        ]
    return _run_threshold(rule, threshold, events, tree, selections)


def _run_threshold(rule, threshold, events, tree, selections):
    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold.get("by")
    # For each group: timestamps of the matching events since the last alert.
    windows = {}
    alerts = []
    for event in events:
        if not _matches(tree, selections, event):
            continue
        if by is None:
            key = None
        elif by in event:
            key = event[by]
        else:
            continue
        ts = event["ts"]
        window = windows.setdefault(key, [])
        window.append(ts)
        # Drop events that can no longer be part of a window ending at ts.
        while ts - window[0] > seconds:
            window.pop(0)
        if len(window) >= count:
            alerts.append({"title": rule["title"], "ts": ts, "key": key})
            windows[key] = []
    return alerts
