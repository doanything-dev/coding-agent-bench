"""Public rule engine: validate, match and run rules."""

from . import condition as _condition
from .errors import RuleError
from .selection import check_selection


def validate(rule):
    """Raise RuleError if the rule is malformed."""
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("detection must be a dict")
    if "condition" not in detection:
        raise RuleError("missing condition")

    for key, selection in detection.items():
        if key != "condition":
            check_selection(selection)

    node = _condition.parse(detection["condition"])
    _condition.check(node, detection)
    return node


def match(rule, event):
    """Return True if the event matches the rule (threshold ignored)."""
    node = validate(rule)
    detection = rule["detection"]
    return _condition.evaluate(node, detection, event)


def run(rule, events):
    """Run the rule over events in order and return the alerts."""
    node = validate(rule)
    detection = rule["detection"]
    title = rule["title"]
    threshold = rule.get("threshold")

    def hit(event):
        return _condition.evaluate(node, detection, event)

    if not threshold:
        return [
            {"title": title, "ts": event["ts"]}
            for event in events
            if hit(event)
        ]

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]
    alerts = []
    groups = {}

    for event in events:
        if not hit(event):
            continue
        if by not in event:
            continue
        key = event[by]
        ts = event["ts"]
        bucket = groups.setdefault(key, [])
        bucket.append(ts)
        while bucket and ts - bucket[0] > seconds:
            bucket.pop(0)
        if len(bucket) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            groups[key] = []

    return alerts
