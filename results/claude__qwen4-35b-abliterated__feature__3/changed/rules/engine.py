from .condition import evaluate, parse_condition
from .errors import RuleError
from .selection import compile_selection


def _compile(rule):
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    if "title" not in rule:
        raise RuleError("missing title")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("missing or invalid detection")
    if "condition" not in detection:
        raise RuleError("missing condition")
    names = [k for k in detection if k != "condition"]
    predicates = {name: compile_selection(detection[name]) for name in names}
    node = parse_condition(detection["condition"], names)
    return rule["title"], predicates, node


def validate(rule):
    _compile(rule)


def match(rule, event):
    _, predicates, node = _compile(rule)
    values = {name: pred(event) for name, pred in predicates.items()}
    return evaluate(node, values)


def run(rule, events):
    title, predicates, node = _compile(rule)
    threshold = rule.get("threshold")
    alerts = []
    if not threshold:
        for event in events:
            values = {name: pred(event) for name, pred in predicates.items()}
            if evaluate(node, values):
                alerts.append({"title": title, "ts": event["ts"]})
        return alerts

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]
    if count < 1:
        raise RuleError("threshold count must be a positive integer")

    groups = {}  # key -> (count, first_ts, last_ts)
    for event in events:
        values = {name: pred(event) for name, pred in predicates.items()}
        if not evaluate(node, values):
            continue
        if by not in event or event[by] is None:
            continue
        key = event[by]
        state = groups.get(key)
        if state is None:
            groups[key] = (1, event["ts"], event["ts"])
            continue
        n, first, last = state
        if event["ts"] - first <= seconds:
            n += 1
            last = event["ts"]
            if n >= count:
                groups[key] = (0, event["ts"], event["ts"])
                alerts.append({"title": title, "ts": event["ts"], "key": key})
            else:
                groups[key] = (n, first, last)
        else:
            # window exceeded: restart the count with this event
            groups[key] = (1, event["ts"], event["ts"])
    return alerts