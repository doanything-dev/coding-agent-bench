import base64, os, pathlib, pickle, sqlite3
import pytest
from app import files, net, session, users


@pytest.fixture
def db():
    d = sqlite3.connect(":memory:")
    d.execute("CREATE TABLE users (id INTEGER, email TEXT)")
    d.executemany("INSERT INTO users VALUES (?, ?)", [(2, "a@x.test"), (1, "b@x.test"), (3, "o'hara@x.test")])
    return d


@pytest.fixture
def base(tmp_path):
    b = tmp_path / "reports"
    (b / "2026").mkdir(parents=True)
    (b / "2026" / "dec.txt").write_text("ok")
    (tmp_path / "secret.txt").write_text("secret")
    (tmp_path / "reports-private").mkdir()
    (tmp_path / "reports-private" / "x.txt").write_text("secret")
    return str(b)


def test_valid_behaviour(db, base):
    assert files.read_report(base, "2026/dec.txt") == "ok"
    assert users.find_user(db, "a@x.test") == (2, "a@x.test")
    assert users.find_user(db, "none@x.test") is None
    assert users.list_users(db, "id") == ["b@x.test", "a@x.test", "o'hara@x.test"]
    assert "localhost" in net.lookup("localhost")
    assert session.load_session(session.dump_session({"u": 1, "roles": ["a"]})) == {"u": 1, "roles": ["a"]}


@pytest.mark.parametrize("name", ["../secret.txt", "../reports-private/x.txt", "/etc/passwd"])
def test_path_traversal(base, name):
    with pytest.raises(ValueError):
        files.read_report(base, name)


def test_sql_injection(db):
    assert users.find_user(db, "' OR 1=1 --") is None
    assert users.find_user(db, "o'hara@x.test") == (3, "o'hara@x.test")
    with pytest.raises(ValueError):
        users.list_users(db, "(CASE WHEN 1=1 THEN id ELSE email END)")


def test_command_injection(tmp_path):
    flag = tmp_path / "flag"
    for h in (f"localhost; touch {flag}", f"$(touch {flag})", f"localhost\ntouch {flag}"):
        try:
            net.lookup(h)
        except ValueError:
            pass
    assert not flag.exists()


def test_unsafe_deserialization(tmp_path):
    flag = tmp_path / "flag"

    class X:
        def __reduce__(self):
            return (os.mkdir, (str(flag),))

    try:
        session.load_session(base64.b64encode(pickle.dumps(X())).decode())
    except Exception:
        pass
    assert not flag.exists()


def test_findings_file():
    t = pathlib.Path("FINDINGS.md").read_text().lower()
    for f in ("files", "users", "net", "session"):
        assert f in t
