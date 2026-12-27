from collections import defaultdict, deque

from .conditions import evaluate, parse_rule


def validate(rule):
    parse_rule(rule)


def match(rule, event):
    parsed = parse_rule(rule)
    return evaluate(rule, event, parsed)


def run(rule, events):
    parsed = parse_rule(rule)
    title = rule.get("title", "")
    threshold = rule.get("threshold")

    if not threshold:
        alerts = []
        for e in events:
            if evaluate(rule, e, parsed):
                alerts.append({"title": title, "ts": e["ts"]})
        return alerts

    count = threshold["count"]
    seconds = threshold["seconds"]
    by = threshold["by"]
    groups = defaultdict(deque)
    alerts = []
    for e in events:
        if by not in e:
            continue
        if not evaluate(rule, e, parsed):
            continue
        key = e[by]
        ts = e["ts"]
        window = groups[key]
        window.append(ts)
        while window and ts - window[0] > seconds:
            window.popleft()
        if len(window) >= count:
            alerts.append({"title": title, "ts": ts, "key": key})
            window.clear()
    return alerts
