from rules import match


def test_equality():
    rule = {"title": "t", "detection": {"sel": {"service": "sshd"}, "condition": "sel"}}
    assert match(rule, {"service": "sshd"})
    assert not match(rule, {"service": "cron"})
