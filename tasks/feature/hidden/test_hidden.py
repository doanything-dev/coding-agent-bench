import pytest
from rules import RuleError, match, run, validate


def rule(cond="s", **sel):
    return {"title": "t", "detection": {**sel, "condition": cond}}


def m(sel, event):
    return match(rule(s=sel), event)


def test_modifiers():
    assert m({"a|contains": "ell"}, {"a": "Hello"}) and m({"a|startswith": "he"}, {"a": "Hello"}) and m({"a|endswith": "LO"}, {"a": "Hello"})
    assert not m({"a|startswith": "ello"}, {"a": "Hello"}) and not m({"a": "hell"}, {"a": "Hello"})


def test_lists_and_all():
    assert m({"a|contains": ["x", "ell"]}, {"a": "hello"}) and not m({"a|contains|all": ["x", "ell"]}, {"a": "hello"})
    assert m({"a|contains|all": ["he", "lo"]}, {"a": "hello"}) and m({"a|all": ["h*", "*o"]}, {"a": "hello"})


def test_list_of_maps():
    assert m([{"a": "1", "b": "2"}, {"c": "3"}], {"c": 3}) and not m([{"a": "1", "b": "2"}, {"c": "3"}], {"a": 1})


def test_case_and_numbers():
    assert m({"a": "ABC"}, {"a": "abc"}) and m({"p": 22}, {"p": "22"}) and m({"p": "22"}, {"p": 22})


def test_regex():
    assert m({"a|re": "b+c"}, {"a": "abbcd"}) and not m({"a|re": "B+c"}, {"a": "abbcd"})


def test_wildcards_are_the_only_special_character():
    assert m({"a": "c:*evil.exe"}, {"a": "C:\\tmp\\evil.exe"}) and m({"a|contains": "a*c"}, {"a": "xxabbbcxx"}) and m({"a": "a*"}, {"a": "a"})
    assert not m({"a": "evil.exe"}, {"a": "evilXexe"}) and not m({"a": "a?"}, {"a": "ab"}) and not m({"a|contains": "[ab]"}, {"a": "a"})


def test_none():
    assert m({"a": None}, {}) and m({"a": None}, {"a": None}) and not m({"a": None}, {"a": ""})
    assert not m({"a|contains": ""}, {}) and not m({"a": "*"}, {}) and m({"a": [None, "x"]}, {})


def ev(cond, **v):
    return match(rule(cond, **{k: {k: "1"} for k in v}), {k: str(x) for k, x in v.items()})


def test_precedence():
    assert ev("a or b and c", a=1, b=0, c=0) and not ev("(a or b) and c", a=1, b=0, c=0)
    assert not ev("not a and b", a=0, b=0) and ev("not a or b", a=1, b=1) and ev("not not a", a=1) and ev("NOT a AND b", a=0, b=1)


def test_of():
    assert ev("1 of s*", s1=0, s2=1, x=0) and not ev("all of s*", s1=0, s2=1, x=1) and ev("all of s*", s1=1, s2=1, x=0)
    assert ev("2 of them", s1=1, s2=0, x=1) and not ev("all of them", s1=1, s2=0, x=1) and ev("x and not 1 of s*", s1=0, s2=0, x=1)


@pytest.mark.parametrize("r", [
    rule("s", s={"a|foo": "x"}), rule("s", s={"a|re": "("}), rule("s and", s={"a": "x"}), rule("(s", s={"a": "x"}), rule("s s", s={"a": "x"}),
    rule("nope", s={"a": "x"}), rule("S", s={"a": "x"}), rule("1 of z*", s={"a": "x"}), rule("", s={"a": "x"}), {"title": "t", "detection": {"s": {"a": "x"}}}])
def test_invalid(r):
    for f in (lambda: validate(r), lambda: match(r, {"a": "x"}), lambda: run(r, [{"ts": 1, "a": "x"}])):
        with pytest.raises(RuleError):
            f()


def test_run_plain():
    assert run(rule(s={"a": "x"}), [{"ts": 1, "a": "x"}, {"ts": 2, "a": "y"}, {"ts": 2, "a": "X"}]) == [{"title": "t", "ts": 1}, {"title": "t", "ts": 2}]


def th(events, count=3, seconds=10):
    r = rule(s={"a": "x"}) | {"threshold": {"count": count, "seconds": seconds, "by": "ip"}}
    return [(a["ts"], a["key"]) for a in run(r, [{"ts": t, "a": "x", **({"ip": k} if k else {})} for t, k in events])]


def test_threshold_window():
    assert th([(0, "p"), (5, "p"), (10, "p")]) == [(10, "p")] and th([(0, "p"), (5, "p"), (11, "p")]) == []
    assert th([(0, "p"), (5, "p"), (11, "p"), (12, "p")]) == [(12, "p")]


def test_threshold_groups_and_reset():
    assert th([(0, "p"), (1, "q"), (2, "p"), (3, None), (4, "p"), (5, "p"), (6, "p"), (7, "q"), (8, "p")]) == [(4, "p"), (8, "p")]
