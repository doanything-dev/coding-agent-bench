"""Rule validation, matching and running."""

from .condition import compile_condition, evaluate
from .errors import RuleError
from .selection import compile_selection

__all__ = ["match", "run", "validate"]

#: Sentinel used to group events when the threshold has no ``by`` field.
_ALL_EVENTS = object()


def _compile_detection(rule):
    """Validate a rule and return (compiled selections by name, condition AST)."""
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("missing condition")
    condition = detection.get("condition")
    if condition is None:
        raise RuleError("missing condition")
    if not isinstance(condition, str):
        raise RuleError("condition must be a string")

    names = [key for key in detection if key != "condition"]
    compiled = {}
    for name in names:
        if not isinstance(name, str):
            raise RuleError("selection names must be strings")
        compiled[name] = compile_selection(detection[name])
    ast = compile_condition(condition, names)
    return compiled, ast


def validate(rule):
    """Raise :class:`RuleError` if the rule is invalid."""
    _compile_detection(rule)


def match(rule, event):
    """Return True if the rule matches a single event. ``threshold`` is ignored."""
    compiled, ast = _compile_detection(rule)
    results = {name: selection.matches(event) for name, selection in compiled.items()}
    return evaluate(ast, results)


def run(rule, events):
    """Run a rule over an iterable of events and return the alerts in order."""
    compiled, ast = _compile_detection(rule)
    title = rule["title"]
    threshold = rule.get("threshold")

    def evaluate_event(event):
        results = {name: sel.matches(event) for name, sel in compiled.items()}
        return evaluate(ast, results)

    if not threshold:
        return [
            {"title": title, "ts": event["ts"]}
            for event in events
            if evaluate_event(event)
        ]

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold.get("by")
    groups = {}
    alerts = []
    for event in events:
        if not evaluate_event(event):
            continue
        if by is not None:
            if by not in event:
                continue  # events without the ``by`` field are ignored
            key = event[by]
            group_key = (type(key).__name__, key) if isinstance(key, bool) else key
        else:
            key = None
            group_key = _ALL_EVENTS

        window = groups.setdefault(group_key, [])
        window.append(event["ts"])
        if len(window) < count:
            continue
        # Keep only what a future window could still start from.
        if len(window) > count:
            del window[:-count]
        if window[-1] - window[0] <= seconds:
            alerts.append({"title": title, "ts": event["ts"], "key": key})
            groups[group_key] = []  # the group starts again from zero

    return alerts
