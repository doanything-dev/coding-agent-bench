"""Public API: validate, match, run (SPEC.md sections "Conditions" and "Running")."""

from collections import deque

from . import conditions
from .errors import RuleError
from .selection import validate_selection


def _detection(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")
    return detection


def _prepare(rule):
    """Validate the rule and return ``(selections, condition AST)``."""
    detection = _detection(rule)
    selections = {k: v for k, v in detection.items() if k != "condition"}
    for selection in selections.values():
        validate_selection(selection)
    node = conditions.parse(detection["condition"])
    conditions.validate_refs(node, selections)
    return selections, node


def validate(rule):
    """Raise RuleError if the rule is invalid (SPEC.md item 9)."""
    _prepare(rule)


def match(rule, event):
    """Return True if ``event`` matches ``rule``; ``threshold`` is ignored."""
    selections, node = _prepare(rule)
    return conditions.evaluate(node, event, selections)


def run(rule, events):
    """Return the list of alerts for ``events`` (SPEC.md item 11)."""
    selections, node = _prepare(rule)
    threshold = rule.get("threshold")
    if threshold is None:
        return [
            {"title": rule.get("title"), "ts": e["ts"]}
            for e in events
            if conditions.evaluate(node, e, selections)
        ]

    try:
        count = threshold["count"]
        seconds = threshold["seconds"]
        by = threshold["by"]
    except (TypeError, KeyError) as exc:
        raise RuleError(f"invalid threshold: {exc}") from exc

    alerts = []
    groups = {}  # group key -> deque of timestamps of matching events
    for event in events:
        if not conditions.evaluate(node, event, selections):
            continue
        if by not in event or event[by] is None:
            continue  # events without the 'by' field are ignored
        window = groups.setdefault(event[by], deque())
        window.append(event["ts"])
        # Drop events too old to ever complete a future window (ts never
        # decreases, so they can never be part of one).
        while len(window) > count and event["ts"] - window[0] > seconds:
            window.popleft()
        if len(window) >= count and event["ts"] - window[0] <= seconds:
            alerts.append(
                {"title": rule.get("title"), "ts": event["ts"], "key": event[by]}
            )
            groups[event[by]] = deque()  # the group starts again from zero
    return alerts