from collections import deque

from .condition import eval_condition, parse_condition
from .errors import RuleError
from .selection import selection_matches, validate_selection


def _compile(rule):
    """Validate a rule and return ``(detection, names, condition_ast)``.

    Raises ``RuleError`` for: an unknown modifier, an invalid regular
    expression, a condition with a syntax error, an unknown selection name,
    or a missing condition.
    """
    if not isinstance(rule, dict):
        raise RuleError("invalid rule")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")
    names = [key for key in detection if key != "condition"]
    for name in names:
        validate_selection(detection[name])
    condition = detection["condition"]
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")
    ast = parse_condition(condition, names)
    return detection, names, ast


def validate(rule):
    _compile(rule)


def match(rule, event):
    """Return whether a single event matches the rule (ignores threshold)."""
    detection, names, ast = _compile(rule)
    return eval_condition(
        ast, names, lambda name: selection_matches(detection[name], event)
    )


def run(rule, events):
    """Return alerts for matching events, applying the optional threshold."""
    detection, names, ast = _compile(rule)
    title = rule["title"]
    threshold = rule.get("threshold")
    if not threshold:
        return [
            {"title": title, "ts": e["ts"]}
            for e in events
            if eval_condition(
                ast, names, lambda name: selection_matches(detection[name], e)
            )
        ]

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]
    groups = {}
    alerts = []
    for e in events:
        # Events without the "by" field are ignored.
        if by not in e:
            continue
        if not eval_condition(
            ast, names, lambda name: selection_matches(detection[name], e)
        ):
            continue
        key = e[by]
        window = groups.setdefault(key, deque())
        window.append(e["ts"])
        # Keep only events within "seconds" of the current one (ts never
        # decreases, so old events can be dropped from the front).
        while window and e["ts"] - window[0] > seconds:
            window.popleft()
        if len(window) >= count:
            alerts.append({"title": title, "ts": e["ts"], "key": key})
            # After an alert the group starts again from zero.
            window.clear()
    return alerts
