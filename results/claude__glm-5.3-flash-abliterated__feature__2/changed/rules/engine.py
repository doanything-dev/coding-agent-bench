"""Rule validation, matching and threshold-based alerting."""

from .condition import check_names, evaluate, parse
from .errors import RuleError
from .selection import matches, validate_selection


def _detection(rule):
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("rule has no detection dict")
    selections = {
        name: value
        for name, value in detection.items()
        if name != "condition"
    }
    if not selections:
        raise RuleError("detection defines no selections")
    return detection, selections


def validate(rule):
    """Raise RuleError if the rule is malformed."""
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection, selections = _detection(rule)
    for name, selection in selections.items():
        if not isinstance(name, str) or not name:
            raise RuleError("invalid selection name {0!r}".format(name))
        validate_selection(selection)
    if "condition" not in detection:
        raise RuleError("missing condition")
    ast = parse(detection["condition"])
    check_names(ast, selections)


def match(rule, event):
    """True if the rule matches one event. ``threshold`` is ignored."""
    validate(rule)
    detection = rule["detection"]
    results = {
        name: matches(selection, event)
        for name, selection in detection.items()
        if name != "condition"
    }
    return bool(evaluate(parse(detection["condition"]), results))


def run(rule, events):
    """Evaluate a rule over ordered, timestamped events and return alerts."""
    validate(rule)
    threshold = rule.get("threshold")
    title = rule["title"]
    detection = rule["detection"]
    ast = parse(detection["condition"])

    if not threshold:
        alerts = []
        for event in events:
            results = {
                name: matches(selection, event)
                for name, selection in detection.items()
                if name != "condition"
            }
            if evaluate(ast, results):
                alerts.append({"title": title, "ts": event["ts"]})
        return alerts

    count = threshold.get("count")
    seconds = threshold.get("seconds")
    by = threshold.get("by")
    if not isinstance(count, int) or isinstance(count, bool) or count < 1:
        raise RuleError("threshold count must be a positive integer")
    if (
        not isinstance(seconds, (int, float))
        or isinstance(seconds, bool)
        or seconds < 0
    ):
        raise RuleError("threshold seconds must be a non-negative number")

    # Per group: the most recent matching timestamps, at most `count` of
    # them. The group has `count` events within `seconds` exactly when the
    # oldest of those `count` is no further back than `seconds`.
    groups = {}
    alerts = []
    for event in events:
        results = {
            name: matches(selection, event)
            for name, selection in detection.items()
            if name != "condition"
        }
        if not evaluate(ast, results):
            continue
        key = event.get(by) if by is not None else None
        if by is not None and key is None:
            continue  # the event has no `by` field: ignored
        ts = event["ts"]
        window = groups.setdefault(key, [])
        window.append(ts)
        if len(window) < count:
            continue
        if ts - window[0] <= seconds:
            alerts.append({"title": title, "ts": ts, "key": key})
            del groups[key]  # the group starts again from zero
        else:
            # The oldest event is already outside every window it could
            # still take part in, so drop it and keep sliding.
            window.pop(0)
    return alerts
