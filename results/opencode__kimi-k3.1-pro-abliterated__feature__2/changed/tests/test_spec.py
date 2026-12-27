import unittest

from rules import RuleError, match, run, validate


def rule_for(selection, condition="sel"):
    return {"title": "test", "detection": {"sel": selection, "condition": condition}}


class SelectionTests(unittest.TestCase):
    def test_and_or_all_and_selection_lists(self):
        rule = rule_for({"a|contains|all": ["x", "y"], "b": ["one", "two"]})
        self.assertTrue(match(rule, {"a": "xy", "b": "two"}))
        self.assertFalse(match(rule, {"a": "x", "b": "two"}))

        alternatives = rule_for([{"a": 1}, {"b": 2}])
        self.assertTrue(match(alternatives, {"b": 2}))
        self.assertFalse(match(alternatives, {"a": 0, "b": 0}))

    def test_modifiers_wildcards_and_case(self):
        cases = [
            ("msg|contains", "failed*word", "xx FAILED password word yy"),
            ("path|startswith", "/usr/*", "/USR/local/bin"),
            ("path|endswith", "*.conf", "ETC/SSH.CONF"),
            ("name", "*", ""),
            ("name", "a*c", "abc"),
            ("name", "a*c", "ac"),
        ]
        for key, value, actual in cases:
            with self.subTest(key=key, value=value, actual=actual):
                self.assertTrue(match(rule_for({key: value}), {"name": actual, "msg": actual, "path": actual}))

        self.assertFalse(match(rule_for({"name": "a.c"}), {"name": "abc"}))
        self.assertFalse(match(rule_for({"name": "a*c"}), {"name": "abd"}))

    def test_regular_expression_is_case_sensitive_search(self):
        rule = rule_for({"msg|re": r"Fail\w+ password"})
        self.assertTrue(match(rule, {"msg": "xx Failed password yy"}))
        self.assertFalse(match(rule, {"msg": "xx failed password yy"}))

    def test_string_conversion_none_and_missing(self):
        self.assertTrue(match(rule_for({"port": 22}), {"port": "22"}))
        self.assertTrue(match(rule_for({"port": "22"}), {"port": 22}))
        self.assertTrue(match(rule_for({"field": None}), {}))
        self.assertTrue(match(rule_for({"field": None}), {"field": None}))
        self.assertFalse(match(rule_for({"field": ""}), {}))
        self.assertFalse(match(rule_for({"field": "*"}), {}))

    def test_invalid_modifiers_and_regular_expressions(self):
        for selection in ({"x|unknown": "a"}, {"x|re": "["}):
            rule = rule_for(selection)
            with self.subTest(selection=selection):
                with self.assertRaises(RuleError):
                    validate(rule)
                with self.assertRaises(RuleError):
                    match(rule, {"x": "a"})
                with self.assertRaises(RuleError):
                    run(rule, [])


class ConditionTests(unittest.TestCase):
    def setUp(self):
        self.rule = {
            "title": "conditions",
            "detection": {
                "sel_one": {"a": 1},
                "sel_two": {"b": 2},
                "other": {"c": 3},
                "condition": "sel_one",
            },
        }

    def check(self, condition, event, expected):
        self.rule["detection"]["condition"] = condition
        self.assertEqual(match(self.rule, event), expected)

    def test_precedence_not_and_parentheses(self):
        event = {"a": 1, "b": 0, "c": 0}
        self.check("sel_one OR sel_two AND other", event, True)
        self.check("(sel_one or sel_two) and other", event, False)
        self.check("not sel_two and sel_one", event, True)
        self.check("NOT (sel_one and other)", event, True)

    def test_quantifiers(self):
        self.check("1 of sel_*", {"a": 1}, True)
        self.check("2 of sel_*", {"a": 1}, False)
        self.check("2 of sel_*", {"a": 1, "b": 2}, True)
        self.check("all of sel_*", {"a": 1, "b": 2}, True)
        self.check("all of them", {"a": 1, "b": 2}, False)
        self.check("3 OF them", {"a": 1, "b": 2, "c": 3}, True)

    def test_invalid_conditions(self):
        invalid = [
            "missing", "sel_one and", "", "(sel_one", "sel_one)",
            "sel_one sel_two", "0 of them", "1 of absent_*", "all of none",
        ]
        for condition in invalid:
            with self.subTest(condition=condition):
                self.rule["detection"]["condition"] = condition
                with self.assertRaises(RuleError):
                    validate(self.rule)

        del self.rule["detection"]["condition"]
        with self.assertRaises(RuleError):
            validate(self.rule)


class RunTests(unittest.TestCase):
    def test_plain_run_preserves_order(self):
        rule = rule_for({"kind": "match"})
        events = [
            {"ts": 3, "kind": "match"},
            {"ts": 4, "kind": "other"},
            {"ts": 5, "kind": "match"},
        ]
        self.assertEqual(run(rule, events), [{"title": "test", "ts": 3}, {"title": "test", "ts": 5}])

    def test_threshold_groups_windows_missing_keys_and_reset(self):
        rule = rule_for({"kind": "match"})
        rule["threshold"] = {"count": 3, "seconds": 10, "by": "src"}
        events = [
            {"ts": 0, "kind": "match", "src": "a"},
            {"ts": 1, "kind": "match"},
            {"ts": 2, "kind": "match", "src": "b"},
            {"ts": 3, "kind": "match", "src": "a"},
            {"ts": 4, "kind": "other", "src": "a"},
            {"ts": 10, "kind": "match", "src": "a"},
            {"ts": 11, "kind": "match", "src": "a"},
            {"ts": 12, "kind": "match", "src": "a"},
            {"ts": 13, "kind": "match", "src": "a"},
            {"ts": 20, "kind": "match", "src": "b"},
            {"ts": 21, "kind": "match", "src": "b"},
        ]
        self.assertEqual(
            run(rule, events),
            [
                {"title": "test", "ts": 10, "key": "a"},
                {"title": "test", "ts": 13, "key": "a"},
            ],
        )

    def test_threshold_window_is_inclusive_and_key_type_is_preserved(self):
        rule = rule_for({"kind": "match"})
        rule["threshold"] = {"count": 2, "seconds": 5, "by": "src"}
        events = [
            {"ts": 1, "kind": "match", "src": 7},
            {"ts": 6, "kind": "match", "src": 7},
            {"ts": 7, "kind": "match", "src": 7},
            {"ts": 13, "kind": "match", "src": 7},
        ]
        self.assertEqual(run(rule, events), [{"title": "test", "ts": 6, "key": 7}])

    def test_match_ignores_threshold(self):
        rule = rule_for({"kind": "match"})
        rule["threshold"] = {"count": 2, "seconds": 5, "by": "src"}
        self.assertTrue(match(rule, {"kind": "match"}))


if __name__ == "__main__":
    unittest.main()
