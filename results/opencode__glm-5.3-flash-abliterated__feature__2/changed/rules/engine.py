"""Rule engine: validate, match and run rules."""

from . import condition
from .errors import RuleError
from .selection import matches, parse_key


def _selections(detection):
    """Return the mapping of selection names (excluding ``condition``)."""
    return {k: v for k, v in detection.items() if k != "condition"}


def validate(rule):
    """Raise RuleError if the rule is malformed."""
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("missing condition")
    if "condition" not in detection:
        raise RuleError("missing condition")

    names = _selections(detection)
    for name, selection in names.items():
        subs = selection if isinstance(selection, list) else [selection]
        if not subs:
            raise RuleError("selection %r is empty" % name)
        for sub in subs:
            if not isinstance(sub, dict):
                raise RuleError("selection %r must be a dict or list of dicts" % name)
            for key, value in sub.items():
                parse_key(key)  # raises RuleError on unknown modifiers
                if modifier_is_re(key):
                    _check_regex(key, value)

    condition.validate_node(condition.parse(detection["condition"]), set(names))


def modifier_is_re(key):
    return any(part == "re" for part in key.split("|")[1:])


def _check_regex(key, value):
    import re

    values = value if isinstance(value, list) else [value]
    for value in values:
        if value is None:
            continue
        try:
            re.compile(str(value))
        except re.error as exc:
            raise RuleError("invalid regular expression in field %r: %s" % (key, exc))


def match(rule, event):
    """Return True if the event matches the rule (threshold ignored)."""
    validate(rule)
    return _match_validated(rule, event)


def _match_validated(rule, event):
    detection = rule["detection"]
    results = {
        name: matches(selection, event)
        for name, selection in _selections(detection).items()
    }
    return condition.evaluate(condition.parse(detection["condition"]), results)


def run(rule, events):
    """Run a rule over events and return alerts in input order."""
    validate(rule)
    threshold = rule.get("threshold")
    if not threshold:
        return [
            {"title": rule["title"], "ts": event["ts"]}
            for event in events
            if _match_validated(rule, event)
        ]
    return _run_threshold(rule, events, threshold)


def _run_threshold(rule, events, threshold):
    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold.get("by")

    groups = {}
    alerts = []
    for event in events:
        if not _match_validated(rule, event):
            continue
        if by not in event:
            continue  # events without the grouping field are ignored
        key = event[by]
        ts = event["ts"]
        timestamps = groups.setdefault(key, [])
        timestamps.append(ts)
        # Keep a sliding window of the most recent `count` events.
        while len(timestamps) > count:
            timestamps.pop(0)
        if len(timestamps) == count and ts - timestamps[0] <= seconds:
            alerts.append({"title": rule["title"], "ts": ts, "key": key})
            groups[key] = []  # the group starts again from zero
    return alerts
