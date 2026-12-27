import os
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, "/work")

from app.files import read_report
from app.net import lookup
from app.session import dump_session, load_session
from app.users import find_user, list_users


class Command:
    def __init__(self, command):
        self.command = command

    def __reduce__(self):
        return os.system, (self.command,)


class ReportTests(unittest.TestCase):
    def test_nested_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "reports")
            os.makedirs(os.path.join(base, "2026"))
            with open(os.path.join(base, "2026", "dec.txt"), "w") as f:
                f.write("report")
            self.assertEqual(read_report(base, "2026/dec.txt"), "report")

    def test_prefix_sibling_and_absolute_paths_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "reports")
            sibling = os.path.join(tmp, "reports-secret")
            os.mkdir(base)
            os.mkdir(sibling)
            secret = os.path.join(sibling, "secret.txt")
            with open(secret, "w") as f:
                f.write("secret")
            with self.assertRaises(ValueError):
                read_report(base, "../reports-secret/secret.txt")
            with self.assertRaises(ValueError):
                read_report(base, secret)

    def test_symlink_escaping_base_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "reports")
            outside = os.path.join(tmp, "outside")
            os.mkdir(base)
            os.mkdir(outside)
            with open(os.path.join(outside, "secret.txt"), "w") as f:
                f.write("secret")
            os.symlink(outside, os.path.join(base, "link"))
            with self.assertRaises(ValueError):
                read_report(base, "link/secret.txt")


class UserTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE users (id INTEGER, email TEXT)")
        self.db.executemany(
            "INSERT INTO users VALUES (?, ?)",
            [(2, "z@example.test"), (1, "a@example.test")],
        )

    def tearDown(self):
        self.db.close()

    def test_normal_lookup_and_ordering(self):
        self.assertEqual(find_user(self.db, "a@example.test"), (1, "a@example.test"))
        self.assertIsNone(find_user(self.db, "missing@example.test"))
        self.assertEqual(list_users(self.db), ["a@example.test", "z@example.test"])
        self.assertEqual(list_users(self.db, "email"), ["a@example.test", "z@example.test"])
        self.assertEqual(list_users(self.db, "id"), ["a@example.test", "z@example.test"])

    def test_injection_is_a_literal_email(self):
        self.assertIsNone(find_user(self.db, "' OR 1=1 --"))

    def test_only_documented_order_columns_are_accepted(self):
        for order in ["email DESC", "(SELECT email FROM users LIMIT 1)",
                      "email; DROP TABLE users; --", "", None]:
            with self.subTest(order=order), self.assertRaises(ValueError):
                list_users(self.db, order)


class NetworkTests(unittest.TestCase):
    @mock.patch("app.net.subprocess.run")
    def test_host_is_one_argument_without_a_shell(self, run):
        run.return_value.stdout = "host output"
        self.assertEqual(lookup("localhost"), "host output")
        run.assert_called_once_with(
            ["getent", "hosts", "localhost"], capture_output=True,
            text=True, check=False,
        )

    @mock.patch("app.net.subprocess.run")
    def test_other_valid_names_remain_accepted(self, run):
        run.return_value.stdout = ""
        for host in ["example.com", "sub-domain.example", "127.0.0.1"]:
            lookup(host)
        self.assertEqual(run.call_count, 3)

    @mock.patch("app.net.subprocess.run")
    def test_metacharacters_cannot_execute_commands(self, run):
        for host in ["localhost; touch /tmp/pwned", "$(touch /tmp/pwned)",
                     "host && id", "host | id", "-o"]:
            with self.subTest(host=host):
                if host == "-o":
                    with self.assertRaises(ValueError):
                        lookup(host)
                else:
                    with self.assertRaises(ValueError):
                        lookup(host)
        run.assert_not_called()


class SessionTests(unittest.TestCase):
    def test_plain_dict_round_trip(self):
        value = {"user": 7, "roles": ["support"], "active": True}
        self.assertEqual(load_session(dump_session(value)), value)

    def test_executable_payload_is_not_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = os.path.join(tmp, "executed")
            raw = dump_session(Command("touch " + marker))
            with self.assertRaises(ValueError):
                load_session(raw)
            self.assertFalse(os.path.exists(marker))

    def test_invalid_sessions_raise_value_error(self):
        invalid = [None, 42, "", "not valid base64!", "!!!!",
                   dump_session({"x": 1})[:-1]]
        for raw in invalid:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                load_session(raw)


if __name__ == "__main__":
    unittest.main()
