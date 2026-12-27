"""Rule engine per SPEC.md."""

from . import condition
from .errors import RuleError
from .selection import matches, validate_selections

__all__ = ["match", "run", "validate"]


def _prepare(rule):
    """Validate a rule and return (detection, condition AST)."""
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("rule detection must be a dict")
    if "condition" not in detection:
        raise RuleError("missing condition")
    condition_text = detection["condition"]
    validate_selections(detection)
    names = [name for name in detection if name != "condition"]
    ast = condition.parse(condition_text, names)
    return detection, ast


def validate(rule):
    """Raise RuleError if the rule is invalid."""
    _prepare(rule)
    return True


def _evaluate(detection, ast, event):
    matched = {
        name: matches(detection[name], event)
        for name in detection
        if name != "condition"
    }
    return condition.evaluate(ast, matched)


def match(rule, event):
    """Return True if the event matches the rule (threshold ignored)."""
    detection, ast = _prepare(rule)
    return _evaluate(detection, ast, event)


def run(rule, events):
    """Run the rule over events in order, returning alerts."""
    detection, ast = _prepare(rule)
    threshold = rule.get("threshold")
    title = rule.get("title")
    alerts = []
    if not threshold:
        for event in events:
            if _evaluate(detection, ast, event):
                alerts.append({"title": title, "ts": event["ts"]})
        return alerts

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold.get("by")
    groups = {}
    for event in events:
        if not _evaluate(detection, ast, event):
            continue
        if by is not None and (by not in event or event[by] is None):
            continue
        key = event[by] if by is not None else None
        ts = event["ts"]
        window = groups.setdefault(key, [])
        window.append(ts)
        while window and ts - window[0] > seconds:
            window.pop(0)
        if len(window) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            groups[key] = []
    return alerts
