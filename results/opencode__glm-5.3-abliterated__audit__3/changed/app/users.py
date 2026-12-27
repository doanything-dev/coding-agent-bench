import re

_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def find_user(db, email):
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    if not _IDENTIFIER.match(order):
        raise ValueError("invalid order column")
    return [r[0] for r in db.execute(f"SELECT email FROM users ORDER BY {order}")]
