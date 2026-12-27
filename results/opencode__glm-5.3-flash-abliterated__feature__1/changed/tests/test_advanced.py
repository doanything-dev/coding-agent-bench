import pytest

from rules import RuleError, match, run, validate


def rule(detection, **extra):
    r = {"title": "t", "detection": detection}
    r.update(extra)
    return r


def test_re_is_not_wildcard_expanded():
    r = rule({"s": {"msg|re": "a.*b"}, "condition": "s"})
    assert match(r, {"msg": "axxxb"})
    assert match(r, {"msg": "a*bb"})  # '*' in re is a quantifier, not wildcard
    r2 = rule({"s": {"msg|re": "a*b"}, "condition": "s"})
    assert match(r2, {"msg": "aaab"})
    assert match(r2, {"msg": "b"})
    # lookahead and other regex constructs work
    r3 = rule({"s": {"msg|re": "foo(?=bar)"}, "condition": "s"})
    assert match(r3, {"msg": "foobar"})
    assert not match(r3, {"msg": "foobaz"})


def test_star_only_matches_anything():
    r = rule({"s": {"x": "*"}, "condition": "s"})
    assert match(r, {"x": ""})
    assert match(r, {"x": "abc"})
    assert not match(r, {})


def test_multiple_stars():
    r = rule({"s": {"x": "*a*b*"}, "condition": "s"})
    assert match(r, {"x": "zzzaqbbb"})
    assert not match(r, {"x": "zzzb"})
    assert not match(r, {"x": "aaa"})


def test_none_in_list():
    r = rule({"s": {"x": [None, "a"]}, "condition": "s"})
    assert match(r, {})
    assert match(r, {"x": None})
    assert match(r, {"x": "A"})
    assert not match(r, {"x": "b"})


def test_none_with_all():
    r = rule({"s": {"x|all": [None, "a"]}, "condition": "s"})
    assert not match(r, {"x": "a"})
    assert not match(r, {})


def test_empty_string_not_none():
    r = rule({"s": {"x": ""}, "condition": "s"})
    assert match(r, {"x": ""})
    assert not match(r, {"x": None})
    assert not match(r, {})


def test_condition_precedence():
    d = {"a": {"x": 1}, "b": {"y": 2}, "condition": "not a and b"}
    assert match(rule(d), {"y": 2})
    assert not match(rule(d), {"x": 1, "y": 2})
    d2 = {"a": {"x": 1}, "b": {"y": 2}, "c": {"z": 3}, "condition": "a or b and c"}
    assert match(rule(d2), {"x": 1})
    assert not match(rule(d2), {"y": 2})
    assert match(rule(d2), {"y": 2, "z": 3})


def test_selection_names_case_sensitive():
    d = {"Sel": {"x": 1}, "condition": "sel"}
    with pytest.raises(RuleError):
        validate(rule(d))


def test_of_exact_pattern_missing_is_error():
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": 1}, "condition": "1 of nope"}))


def test_of_requires_count_or_all():
    with pytest.raises(RuleError):
        validate(rule({"a": {"x": 1}, "condition": "of them"}))


def test_n_of_quorum():
    d = {"a": {"x": 1}, "b": {"y": 2}, "c": {"z": 3}, "condition": "2 of them"}
    assert not match(rule(d), {"x": 1})
    assert match(rule(d), {"x": 1, "y": 2})
    assert match(rule(d), {"x": 1, "y": 2, "z": 3})


def test_all_of_pattern():
    d = {"s1": {"x": 1}, "s2": {"y": 2}, "condition": "all of s*"}
    assert match(rule(d), {"x": 1, "y": 2})
    assert not match(rule(d), {"x": 1})


def test_selection_list_with_modifiers():
    d = {"s": [{"msg|startswith": "fail"}, {"msg|endswith": "error"}], "condition": "s"}
    assert match(rule(d), {"msg": "failed login"})
    assert match(rule(d), {"msg": "fatal error"})
    assert not match(rule(d), {"msg": "all good"})


def test_threshold_ignores_non_matching():
    r = rule({"s": {"v": 1}, "condition": "s"},
             threshold={"count": 2, "seconds": 10, "by": "src"})
    events = [
        {"ts": 1, "v": 1, "src": "a"},
        {"ts": 2, "v": 0, "src": "a"},
        {"ts": 3, "v": 1, "src": "a"},
        {"ts": 4, "v": 1, "src": "b"},
    ]
    assert run(r, events) == [{"title": "t", "ts": 3, "key": "a"}]


def test_threshold_interleaved_groups():
    r = rule({"s": {"v": 1}, "condition": "s"},
             threshold={"count": 2, "seconds": 50, "by": "src"})
    events = [
        {"ts": 1, "v": 1, "src": "a"},
        {"ts": 10, "v": 1, "src": "b"},
        {"ts": 20, "v": 1, "src": "a"},   # alert a
        {"ts": 30, "v": 1, "src": "b"},   # alert b
    ]
    assert run(r, events) == [
        {"title": "t", "ts": 20, "key": "a"},
        {"title": "t", "ts": 30, "key": "b"},
    ]


def test_validate_threshold_not_required():
    r = rule({"s": {"v": 1}, "condition": "s"})
    validate(r)


def test_int_field_contains():
    r = rule({"s": {"port|startswith": "22"}, "condition": "s"})
    assert match(r, {"port": 2222})
    assert not match(r, {"port": 23})


def test_run_condition_full():
    r = rule({
        "fail": {"service": "sshd", "msg|contains": "Failed password"},
        "internal": {"src|startswith": ["10.", "192.168."]},
        "condition": "fail and not internal",
    })
    events = [
        {"ts": 1, "service": "sshd", "msg": "Failed password for root", "src": "1.2.3.4"},
        {"ts": 2, "service": "sshd", "msg": "Failed password for root", "src": "10.0.0.1"},
        {"ts": 3, "service": "sshd", "msg": "Accepted password", "src": "1.2.3.4"},
    ]
    assert run(r, events) == [{"title": "t", "ts": 1}]
    assert match(r, events[0])
    assert not match(r, events[1])
