"""Public entry points: validate, match and run."""
from .condition import compile_condition
from .errors import RuleError
from .selection import compile_selection


def _compile(rule):
    """Validate a rule and return an event predicate for its detection."""
    detection = rule.get("detection") if isinstance(rule, dict) else None
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")

    selections = {}
    for name, selection in detection.items():
        if name == "condition":
            continue
        if not isinstance(selection, (dict, list)):
            raise RuleError(f"selection {name!r} must be a dict or a list of dicts")
        selections[name] = compile_selection(selection)

    return compile_condition(detection["condition"], selections)


def validate(rule):
    _compile(rule)
    if isinstance(rule, dict) and "threshold" in rule:
        _threshold(rule["threshold"])


def match(rule, event):
    return _compile(rule)(event)


def _threshold(threshold):
    if not isinstance(threshold, dict) or not {"count", "seconds", "by"} <= threshold.keys():
        raise RuleError("threshold requires count, seconds and by")
    return threshold["count"], threshold["seconds"], threshold["by"]


def _threshold_alerts(rule, predicate, events):
    count, seconds, by = _threshold(rule["threshold"])
    windows = {}  # group value -> timestamps of matching events since the last alert
    alerts = []
    for event in events:
        if not predicate(event) or by not in event:
            continue
        key = event[by]
        ts = event["ts"]
        window = windows.setdefault(key, [])
        window.append(ts)
        # Keep only the events that lie within `seconds` of this one.
        while window and ts - window[0] > seconds:
            window.pop(0)
        if len(window) >= count:
            alerts.append({"title": rule["title"], "ts": ts, "key": key})
            windows[key] = []
    return alerts


def run(rule, events):
    predicate = _compile(rule)
    if "threshold" in rule:
        return _threshold_alerts(rule, predicate, events)
    return [{"title": rule["title"], "ts": e["ts"]} for e in events if predicate(e)]
