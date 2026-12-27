from .condition import check_names, evaluate, parse
from .errors import RuleError
from .selection import validate_selection


def validate(rule):
    """Raise RuleError if the rule is invalid."""
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("missing condition")
    for name, selection in detection.items():
        if name != "condition":
            validate_selection(selection)
    check_names(parse(detection["condition"]), detection)


def match(rule, event):
    """True if *event* satisfies the rule's condition (threshold ignored)."""
    validate(rule)
    detection = rule["detection"]
    return evaluate(parse(detection["condition"]), detection, event)


def run(rule, events):
    """Alerts for *events* in input order."""
    validate(rule)
    detection = rule["detection"]
    node = parse(detection["condition"])
    title = rule["title"]
    threshold = rule.get("threshold")
    if not threshold:
        return [{"title": title, "ts": e["ts"]} for e in events if evaluate(node, detection, e)]

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]
    windows = {}
    alerts = []
    for e in events:
        if not evaluate(node, detection, e):
            continue
        if e.get(by) is None:
            continue
        key = e[by]
        window = windows.setdefault(key, [])
        window.append(e["ts"])
        while window and window[-1] - window[0] > seconds:
            window.pop(0)
        if len(window) >= count:
            alerts.append({"title": title, "ts": e["ts"], "key": key})
            windows[key] = []
    return alerts