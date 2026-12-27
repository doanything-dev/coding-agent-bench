import pytest

from rules import RuleError, match, run, validate


def rule(condition, **selections):
    detection = dict(selections)
    detection["condition"] = condition
    return {"title": "t", "detection": detection}


# --- selections -----------------------------------------------------------


def test_equality_case_insensitive_and_string_coercion():
    r = rule("sel", sel={"service": "SSHD"})
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "SSHD"})
    assert not match(r, {"service": "cron"})
    assert not match(r, {"port": 22})
    r2 = rule("sel", sel={"port": 22})
    assert match(r2, {"port": "22"})
    assert not match(r2, {"port": 23})


def test_list_of_values_is_or():
    r = rule("sel", sel={"service": ["sshd", "cron"]})
    assert match(r, {"service": "sshd"})
    assert match(r, {"service": "cron"})
    assert not match(r, {"service": "apache"})


def test_all_modifier_requires_every_value():
    r = rule("sel", sel={"msg|contains|all": ["failed", "password"]})
    assert match(r, {"msg": "Failed password for root"})
    assert not match(r, {"msg": "Failed login for root"})
    assert not match(r, {"msg": "accepted password"})


def test_all_with_plain_equality():
    r = rule("sel", sel={"service|all": ["sshd", "sshd"]})
    assert match(r, {"service": "sshd"})
    r2 = rule("sel", sel={"service|all": ["sshd", "cron"]})
    assert not match(r2, {"service": "sshd"})


def test_selection_as_list_of_dicts_is_or():
    r = rule("sel", sel=[{"a": "1"}, {"b": "2"}])
    assert match(r, {"a": "1"})
    assert match(r, {"b": "2"})
    assert match(r, {"a": "1", "b": "x"})
    assert not match(r, {"a": "9", "b": "9"})


def test_contains_startswith_endswith():
    assert match(rule("s", s={"m|contains": "lic"}), {"m": "Alice"})
    assert not match(rule("s", s={"m|contains": "bo"}), {"m": "Alice"})
    assert match(rule("s", s={"m|startswith": "ali"}), {"m": "Alice"})
    assert not match(rule("s", s={"m|startswith": "lice"}), {"m": "Alice"})
    assert match(rule("s", s={"m|endswith": "CE"}), {"m": "Alice"})
    assert not match(rule("s", s={"m|endswith": "Ali"}), {"m": "Alice"})


def test_wildcards():
    assert match(rule("s", s={"m": "fail*"}), {"m": "failed password"})
    assert match(rule("s", s={"m": "*password"}), {"m": "failed password"})
    assert match(rule("s", s={"m": "failed*password"}), {"m": "failed password"})
    assert not match(rule("s", s={"m": "failed*password"}), {"m": "failed"})
    assert match(rule("s", s={"m": "*"}), {"m": "anything at all"})
    assert not match(rule("s", s={"m": "*"}), {"other": "x"})
    # `*` works together with the modifiers.
    assert match(rule("s", s={"m|contains": "a*c"}), {"m": "zzabczz"})
    assert match(rule("s", s={"m|startswith": "10.*"}), {"m": "10.1.2.3"})
    assert match(rule("s", s={"m|endswith": "*.1"}), {"m": "10.1.2.1"})
    assert not match(rule("s", s={"m|endswith": "2.*1"}), {"m": "10.1.2.1x"})


def test_regex_modifier():
    r = rule("s", s={"m|re": r"Fail(ed)? password"})
    assert match(r, {"m": "Failed password"})
    assert match(r, {"m": "xx Failed password yy"})
    assert not match(r, {"m": "failed password"})
    assert not match(r, {"m": "Failure"})


def test_regex_is_case_sensitive_and_searches():
    r = rule("s", s={"m|re": "failed"})
    assert match(r, {"m": "xx failed yy"})
    assert not match(r, {"m": "xx Failed yy"})
    assert not match(r, {"m": "fail"})


def test_none_value_matches_missing_or_none():
    r = rule("s", s={"user": None})
    assert match(r, {})
    assert match(r, {"user": None})
    assert not match(r, {"user": "root"})
    assert not match(r, {"user": ""})
    r2 = rule("s", s={"user": ["root", None]})
    assert match(r2, {})
    assert match(r2, {"user": "root"})
    assert not match(r2, {"user": "bob"})


def test_missing_field_matches_nothing_else():
    r = rule("s", s={"user": "None"})
    assert not match(r, {})
    assert not match(r, {"user": None})
    assert not match(rule("s", s={"user": "*"}), {"user": None})


def test_unknown_modifier_is_error():
    r = rule("s", s={"m|foo": "x"})
    with pytest.raises(RuleError):
        validate(r)
    with pytest.raises(RuleError):
        match(r, {"m": "x"})


def test_invalid_regex_is_error():
    r = rule("s", s={"m|re": "a("})
    with pytest.raises(RuleError):
        validate(r)


def test_invalid_regex_in_unused_selection_is_error():
    r = rule("a", a={"x": "1"}, b={"y|re": "("})
    with pytest.raises(RuleError):
        validate(r)


# --- conditions -----------------------------------------------------------


def test_boolean_operators_and_precedence():
    r = rule("a and not b or c", a={"x": "1"}, b={"y": "1"}, c={"z": "1"})
    assert match(r, {"x": "1"})
    assert not match(r, {"x": "1", "y": "1"})
    assert match(r, {"z": "1"})
    assert not match(r, {})
    r2 = rule("a or b and c", a={"x": "1"}, b={"y": "1"}, c={"z": "1"})
    assert match(r2, {"x": "1"})
    assert not match(r2, {"y": "1"})
    assert match(r2, {"y": "1", "z": "1"})


def test_parentheses():
    r = rule("(a or b) and c", a={"x": "1"}, b={"y": "1"}, c={"z": "1"})
    assert match(r, {"x": "1", "z": "1"})
    assert not match(r, {"x": "1"})
    assert not match(r, {"z": "1"})


def test_operators_case_insensitive_and_nested_not():
    r = rule("NOT a AND b", a={"x": "1"}, b={"y": "1"})
    assert match(r, {"y": "1"})
    assert not match(r, {"x": "1", "y": "1"})
    assert match(rule("not not a", a={"x": "1"}), {"x": "1"})
    assert not match(rule("NOT (a OR b)", a={"x": "1"}, b={"y": "1"}), {"y": "1"})


def test_one_of_them_and_all_of_them():
    r = rule("1 of them", a={"x": "1"}, b={"y": "1"})
    assert match(r, {"x": "1"})
    assert match(r, {"y": "1"})
    assert not match(r, {})
    assert match(r, {"x": "1", "y": "1"})
    r2 = rule("all of them", a={"x": "1"}, b={"y": "1"})
    assert match(r2, {"x": "1", "y": "1"})
    assert not match(r2, {"x": "1"})


def test_n_of_pattern():
    selections = {"sel_a": {"x": "1"}, "sel_b": {"y": "1"}, "sel_c": {"z": "1"}, "other": {"w": "1"}}
    r = rule("2 of sel_*", **selections)
    assert not match(r, {"x": "1"})
    assert match(r, {"x": "1", "y": "1"})
    assert not match(r, {"w": "1", "x": "1"})
    r2 = rule("3 of sel_*", **selections)
    assert match(r2, {"x": "1", "y": "1", "z": "1"})
    assert not match(r2, {"x": "1", "y": "1"})
    assert match(rule("all of sel_*", **selections), {"x": "1", "y": "1", "z": "1"})


def test_pattern_matching_no_selection_is_error():
    with pytest.raises(RuleError):
        validate(rule("1 of missing_*", a={"x": "1"}))
    with pytest.raises(RuleError):
        validate(rule("1 of them"))


def test_unknown_selection_and_missing_condition():
    with pytest.raises(RuleError):
        validate(rule("nope", a={"x": "1"}))
    with pytest.raises(RuleError):
        validate({"title": "t", "detection": {"a": {"x": "1"}}})
    with pytest.raises(RuleError):
        validate({"title": "t"})


def test_condition_syntax_errors():
    for condition in ["a and", "and a", "(a", "a)", "1 of", "0 of a", "a b", ""]:
        with pytest.raises(RuleError):
            validate(rule(condition, a={"x": "1"}))
    with pytest.raises(RuleError):
        match(rule("a and", a={"x": "1"}), {"x": "1"})


# --- running --------------------------------------------------------------


def test_run_without_threshold():
    r = rule("sel", sel={"service": "sshd"})
    events = [{"ts": 1, "service": "sshd"}, {"ts": 2, "service": "cron"}, {"ts": 3, "service": "sshd"}]
    assert run(r, events) == [{"title": "t", "ts": 1}, {"title": "t", "ts": 3}]


def test_match_ignores_threshold():
    r = {"title": "t", "detection": {"sel": {"service": "sshd"}, "condition": "sel"},
         "threshold": {"count": 5, "seconds": 60, "by": "src"}}
    assert match(r, {"ts": 1, "src": "a", "service": "sshd"})
    assert not match(r, {"ts": 1, "src": "a", "service": "cron"})


def brute_force(threshold):
    return {"title": "SSH brute force",
            "detection": {"fail": {"service": "sshd", "msg|contains": "Failed password"},
                          "internal": {"src|startswith": ["10.", "192.168."]},
                          "condition": "fail and not internal"},
            "threshold": threshold}


def test_threshold_grouping_and_reset():
    r = brute_force({"count": 3, "seconds": 60, "by": "src"})
    events = [
        {"ts": 0, "src": "a", "service": "sshd", "msg": "Failed password"},
        {"ts": 10, "src": "a", "service": "sshd", "msg": "Failed password"},
        {"ts": 20, "src": "b", "service": "sshd", "msg": "Failed password"},
        {"ts": 30, "src": "a", "service": "sshd", "msg": "Failed password"},
        {"ts": 40, "src": "a", "service": "sshd", "msg": "Failed password"},
        {"ts": 50, "src": "a", "service": "sshd", "msg": "Failed password"},
        {"ts": 60, "src": "a", "service": "sshd", "msg": "Failed password"},
    ]
    assert run(r, events) == [
        {"title": "SSH brute force", "ts": 30, "key": "a"},
        {"title": "SSH brute force", "ts": 60, "key": "a"},
    ]


def test_threshold_window():
    r = brute_force({"count": 2, "seconds": 30, "by": "src"})
    events = [
        {"ts": 0, "src": "a", "service": "sshd", "msg": "Failed password"},
        {"ts": 31, "src": "a", "service": "sshd", "msg": "Failed password"},
        {"ts": 61, "src": "a", "service": "sshd", "msg": "Failed password"},
        {"ts": 62, "src": "a", "service": "sshd", "msg": "Failed password"},
    ]
    assert run(r, events) == [{"title": "SSH brute force", "ts": 61, "key": "a"}]
    r2 = brute_force({"count": 2, "seconds": 31, "by": "src"})
    assert run(r2, events) == [
        {"title": "SSH brute force", "ts": 31, "key": "a"},
        {"title": "SSH brute force", "ts": 62, "key": "a"},
    ]


def test_threshold_ignores_events_without_by_field_and_non_matching():
    r = brute_force({"count": 2, "seconds": 60, "by": "src"})
    events = [
        {"ts": 0, "src": "a", "service": "sshd", "msg": "Failed password"},
        {"ts": 1, "service": "sshd", "msg": "Failed password"},
        {"ts": 2, "src": "a", "service": "sshd", "msg": "Failed password"},
        {"ts": 3, "src": "a", "service": "cron", "msg": "Failed password"},
    ]
    assert run(r, events) == [{"title": "SSH brute force", "ts": 2, "key": "a"}]


def test_threshold_key_is_value_as_in_event():
    r = {"title": "t", "detection": {"sel": {"port": "22"}, "condition": "sel"},
         "threshold": {"count": 1, "seconds": 60, "by": "port"}}
    assert run(r, [{"ts": 5, "port": 22}]) == [{"title": "t", "ts": 5, "key": 22}]


def test_threshold_count_one():
    r = brute_force({"count": 1, "seconds": 60, "by": "src"})
    events = [{"ts": 1, "src": "a", "service": "sshd", "msg": "Failed password"},
              {"ts": 2, "src": "a", "service": "sshd", "msg": "Failed password"}]
    assert run(r, events) == [
        {"title": "SSH brute force", "ts": 1, "key": "a"},
        {"title": "SSH brute force", "ts": 2, "key": "a"},
    ]


def test_run_raises_for_invalid_rule():
    r = rule("nope", a={"x": "1"})
    with pytest.raises(RuleError):
        run(r, [{"ts": 1}])
