"""Public rule-engine entry points: ``validate``, ``match`` and ``run``."""

from .condition import compile_condition
from .errors import RuleError
from .selection import compile_selection


def _validate_detection(detection):
    if not isinstance(detection, dict):
        raise RuleError("detection must be a dict")
    condition = detection.get("condition")
    if condition is None and "condition" not in detection:
        raise RuleError("missing condition")
    selections = {
        key: compile_selection(value)
        for key, value in detection.items()
        if key != "condition"
    }
    matcher = compile_condition(condition, selections)
    return selections, matcher


def validate(rule):
    """Raise RuleError if the rule is invalid."""
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    _validate_detection(rule.get("detection"))


def _compile(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    return _validate_detection(rule.get("detection"))[1]


def match(rule, event):
    """Return True if the event matches the rule (ignoring threshold)."""
    return _compile(rule)(event)


def run(rule, events):
    """Run the rule over events, returning alerts in input order."""
    matcher = _compile(rule)
    title = rule.get("title")
    threshold = rule.get("threshold")

    if not threshold:
        return [
            {"title": title, "ts": event["ts"]}
            for event in events
            if matcher(event)
        ]

    count_required = threshold.get("count")
    seconds = threshold.get("seconds")
    by = threshold.get("by")
    if not isinstance(count_required, int) or isinstance(count_required, bool) \
            or count_required < 1:
        raise RuleError("threshold.count must be a positive integer")
    if not isinstance(seconds, int) or isinstance(seconds, bool) or seconds < 0:
        raise RuleError("threshold.seconds must be a non-negative integer")
    if not isinstance(by, str):
        raise RuleError("threshold.by must be a string")

    alerts = []
    # group key -> matching ts of the current window, newest last
    groups = {}
    for event in events:
        if not matcher(event):
            continue
        if by not in event:
            continue  # events without the by field are ignored
        key = event[by]
        ts = event["ts"]
        window = groups.setdefault(key, [])
        window.append(ts)
        # Only the most recent `count` matching events can complete a count,
        # so older ones can be dropped.
        if len(window) > count_required:
            del window[: len(window) - count_required]
        if (
            len(window) == count_required
            and window[-1] - window[0] <= seconds
        ):
            alerts.append({"title": title, "ts": ts, "key": key})
            groups[key] = []  # the group starts again from zero
    return alerts
