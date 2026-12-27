from . import condition
from .errors import RuleError
from .selection import matches, validate_selection_value


def _selections(detection):
    return {key: value for key, value in detection.items() if key != "condition"}


def _check_selections(names):
    for key, value in names.items():
        if not key.split("|")[0]:
            raise RuleError("unknown modifier in key: %r" % (key,))
        if isinstance(value, list):
            for sel in value:
                if isinstance(sel, dict):
                    for sub_key, sub_value in sel.items():
                        if not sub_key.split("|")[0]:
                            raise RuleError("unknown modifier in key: %r" % (sub_key,))
                        validate_selection_value(sub_key, sub_value)
                else:
                    validate_selection_value(key, sel)
        elif isinstance(value, dict):
            for sub_key, sub_value in value.items():
                if not sub_key.split("|")[0]:
                    raise RuleError("unknown modifier in key: %r" % (sub_key,))
                validate_selection_value(sub_key, sub_value)
        else:
            validate_selection_value(key, value)


def validate(rule):
    if not isinstance(rule, dict) or not isinstance(rule.get("detection"), dict):
        raise RuleError("missing condition")
    detection = rule["detection"]
    if "condition" not in detection:
        raise RuleError("missing condition")
    names = _selections(detection)
    _check_selections(names)
    condition.validate_condition(detection["condition"], names)


def _evaluator(event, names):
    def evaluate(name):
        return matches(names[name], event)

    return evaluate


def match(rule, event):
    validate(rule)
    detection = rule["detection"]
    names = _selections(detection)
    tree = condition.parse(detection["condition"])
    return condition.evaluate(tree, names, _evaluator(event, names))


def _threshold_alerts(rule, events):
    threshold = rule["threshold"]
    try:
        count = int(threshold["count"])
        seconds = int(threshold["seconds"])
        by = threshold["by"]
    except (KeyError, TypeError, ValueError) as exc:
        raise RuleError("invalid threshold") from exc
    if count < 1:
        raise RuleError("invalid threshold")

    detection = rule["detection"]
    names = _selections(detection)
    tree = condition.parse(detection["condition"])

    alerts = []
    windows = {}
    for event in events:
        if not condition.evaluate(tree, names, _evaluator(event, names)):
            continue
        if by not in event or event[by] is None:
            continue
        key = event[by]
        ts = event["ts"]
        window = windows.setdefault(key, [])
        window.append(ts)
        while window and ts - window[0] > seconds:
            window.pop(0)
        if len(window) >= count:
            alerts.append({"title": rule["title"], "ts": ts, "key": key})
            windows[key] = []
    return alerts


def run(rule, events):
    if rule.get("threshold"):
        validate(rule)
        return _threshold_alerts(rule, events)
    validate(rule)
    detection = rule["detection"]
    names = _selections(detection)
    tree = condition.parse(detection["condition"])
    alerts = []
    for event in events:
        if condition.evaluate(tree, names, _evaluator(event, names)):
            alerts.append({"title": rule["title"], "ts": event["ts"]})
    return alerts
