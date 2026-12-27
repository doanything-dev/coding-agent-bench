"""Public engine: validate, match, run (SPEC.md rules 9-11)."""

from .condition import evaluate, parse_condition
from .errors import RuleError
from .selection import compile_selection


def _compile_rule(rule):
    """Validate a rule and return compiled pieces, or raise RuleError."""
    if not isinstance(rule, dict):
        raise RuleError(f"rule must be a dict, got {rule!r}")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("rule must have a 'detection' dict")
    if "condition" not in detection:
        raise RuleError("missing condition")
    condition = detection["condition"]

    selections = {k: v for k, v in detection.items() if k != "condition"}
    if not selections:
        raise RuleError("no selections in rule")
    compiled_selections = {}
    for name, sel in selections.items():
        try:
            compiled_selections[name] = compile_selection(sel)
        except RuleError as exc:
            raise RuleError(f"selection {name!r}: {exc}") from exc

    tree = parse_condition(condition, compiled_selections.keys())
    return compiled_selections, tree


def validate(rule):
    """Raise RuleError if the rule is invalid; return None otherwise."""
    _compile_rule(rule)


def match(rule, event):
    """Return True if the event matches the rule's condition."""
    compiled_selections, tree = _compile_rule(rule)
    return evaluate(tree, compiled_selections, event)


def _no_threshold_alerts(rule, events):
    return [
        {"title": rule["title"], "ts": e["ts"]}
        for e in events
        if match(rule, e)
    ]


def _validate_threshold(rule):
    threshold = rule["threshold"]
    if not isinstance(threshold, dict):
        raise RuleError("'threshold' must be a dict")
    count = threshold.get("count")
    seconds = threshold.get("seconds")
    by = threshold.get("by")
    for field, value in (("count", count), ("seconds", seconds), ("by", by)):
        if value is None:
            raise RuleError(f"threshold is missing {field!r}")
    if not isinstance(count, int) or isinstance(count, bool) or count < 1:
        raise RuleError(
            f"threshold 'count' must be a positive integer, got {count!r}"
        )
    if not isinstance(seconds, int) or isinstance(seconds, bool) or seconds < 0:
        raise RuleError(
            f"threshold 'seconds' must be a non-negative integer, got {seconds!r}"
        )
    if not isinstance(by, str):
        raise RuleError(f"threshold 'by' must be a string, got {by!r}")


def _threshold_alerts(rule, events):
    _validate_threshold(rule)
    compiled_selections, tree = _compile_rule(rule)

    # key -> (first_ts, count_of_matching_events_in_current_window)
    groups = {}
    alerts = []
    for event in events:
        if not evaluate(tree, compiled_selections, event):
            continue
        by = rule["threshold"]["by"]
        if by not in event:
            continue  # events without the group field are ignored
        key = event[by]
        state = groups.get(key)
        if state is None:
            groups[key] = (event["ts"], 1)
            continue
        first_ts, n = state
        if event["ts"] - first_ts <= rule["threshold"]["seconds"]:
            n += 1
        else:
            first_ts, n = event["ts"], 1  # window restarts
        if n >= rule["threshold"]["count"]:
            alerts.append(
                {"title": rule["title"], "ts": event["ts"], "key": key}
            )
            del groups[key]  # after an alert the group starts again from zero
        else:
            groups[key] = (first_ts, n)
    return alerts


def run(rule, events):
    """Return the list of alerts for the given events, in input order."""
    if rule.get("threshold") is not None:
        return _threshold_alerts(rule, list(events))
    return _no_threshold_alerts(rule, list(events))