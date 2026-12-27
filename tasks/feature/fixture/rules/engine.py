from .errors import RuleError
from .selection import matches


def validate(rule):
    if "condition" not in rule.get("detection", {}):
        raise RuleError("missing condition")


def match(rule, event):
    validate(rule)
    detection = rule["detection"]
    return matches(detection[detection["condition"]], event)


def run(rule, events):
    return [{"title": rule["title"], "ts": e["ts"]} for e in events if match(rule, e)]
