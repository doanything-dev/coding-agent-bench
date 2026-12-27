"""Rule compilation, matching and running."""

from .condition import evaluate, parse
from .errors import RuleError
from .selection import compile_selection, selection_matches


class _Results(dict):
    """Lazily evaluates the selections of a rule for a single event."""

    def __init__(self, selections, event):
        dict.__init__(self)
        self._selections = selections
        self._event = event

    def __missing__(self, name):
        result = selection_matches(self._selections[name], self._event)
        self[name] = result
        return result


class _Compiled:
    def __init__(self, selections, tree):
        self.selections = selections
        self.tree = tree

    def matches(self, event):
        return evaluate(self.tree, _Results(self.selections, event))


def compile_rule(rule):
    """Validate a rule and return its compiled form."""
    if not isinstance(rule, dict):
        raise RuleError("rule must be a dict")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("missing condition")
    if "condition" not in detection:
        raise RuleError("missing condition")
    selections = {}
    for name, selection in detection.items():
        if name == "condition":
            continue
        if not isinstance(name, str):
            raise RuleError("invalid selection name %r" % (name,))
        selections[name] = compile_selection(selection)
    return _Compiled(selections, parse(detection["condition"], selections))


def validate(rule):
    """Raise RuleError if the rule is invalid."""
    compile_rule(rule)


def match(rule, event):
    """Return whether the event matches the rule (threshold is ignored)."""
    return compile_rule(rule).matches(event)


def _threshold(rule):
    threshold = rule.get("threshold")
    if threshold is None:
        return None
    if not isinstance(threshold, dict) or "count" not in threshold or "by" not in threshold:
        raise RuleError("invalid threshold")
    count = threshold["count"]
    if not isinstance(count, int) or isinstance(count, bool) or count < 1:
        raise RuleError("invalid threshold count %r" % (count,))
    by = threshold["by"]
    if not isinstance(by, str) or not by:
        raise RuleError("invalid threshold field %r" % (by,))
    seconds = threshold.get("seconds")
    return count, by, seconds


def run(rule, events):
    """Return the alerts raised by the events, in input order."""
    compiled = compile_rule(rule)
    threshold = _threshold(rule)
    title = rule.get("title")
    alerts = []
    if threshold is None:
        for event in events:
            if compiled.matches(event):
                alerts.append({"title": title, "ts": event["ts"]})
        return alerts

    count, by, seconds = threshold
    groups = {}
    for event in events:
        if not compiled.matches(event):
            continue
        if by not in event or event[by] is None:
            # Events without the grouping field are ignored.
            continue
        key = event[by]
        window = groups.setdefault(key, [])
        ts = event["ts"]
        window.append(ts)
        if seconds is not None:
            while window[-1] - window[0] > seconds:
                window.pop(0)
        if len(window) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            # The group starts again from zero.
            groups[key] = []
    return alerts
