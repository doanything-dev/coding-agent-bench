# Rule engine

Events are flat dicts with string or integer values. A rule is a dict:

```python
{
    "title": "SSH brute force",
    "detection": {
        "fail": {"service": "sshd", "msg|contains": "Failed password"},
        "internal": {"src|startswith": ["10.", "192.168."]},
        "condition": "fail and not internal",
    },
    "threshold": {"count": 5, "seconds": 60, "by": "src"},   # optional
}
```

## Selections

1. A selection is a dict of `field` or `field|modifier` or `field|modifier|all` to a value or a list of values. All keys must match (AND). A list matches if any value matches (OR); with `|all`, every value must match.
2. A selection can also be a list of such dicts. It matches if any of them matches.
3. Modifiers: `contains`, `startswith`, `endswith`, `re`. Without a modifier the values must be equal. `field|all` without another modifier is valid.
4. Matching is case-insensitive for everything except `re`, which is case-sensitive and uses search semantics (not anchored). Values and event fields are compared as strings, so `22` matches `"22"`.
5. In a value without `re`, `*` matches any number of characters, including none, and works together with the modifiers. There is no escape for `*`. All other characters are literal.
6. The value `None` matches when the field is missing or is `None` in the event. A missing field matches nothing else. The empty string is not `None`.

## Conditions

7. Operators `not`, `and`, `or` with the usual precedence (`not` binds tightest, then `and`, then `or`) and parentheses. Operators are case-insensitive, selection names are case-sensitive.
8. `1 of PATTERN` and `all of PATTERN`, where PATTERN is `them` (every selection) or a name with a trailing `*`, e.g. `1 of sel_*`. `N of PATTERN` works for any positive integer N and means at least N. A pattern that matches no selection is an error.
9. `validate(rule)` raises `RuleError` for: an unknown modifier, an invalid regular expression, a condition with a syntax error, an unknown selection name, or a missing condition. `match` and `run` raise the same error for such rules.

## Running

10. `match(rule, event)` returns True or False and ignores `threshold`.
11. `run(rule, events)` returns a list of alerts for events in input order; each event has an integer `ts` in seconds, and `ts` never decreases.
    - Without `threshold`, there is one alert `{"title": ..., "ts": ...}` per matching event.
    - With `threshold`, matching events are grouped by the value of the `by` field; events without that field are ignored. An alert `{"title": ..., "ts": ..., "key": ...}` is raised when a group has `count` matching events within `seconds`, meaning last ts - first ts <= seconds. `ts` is that of the event that completes the count, `key` is the group value as it is in the event. After an alert the group starts again from zero.
