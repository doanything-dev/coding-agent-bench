import string

_VALID_ORDER = set(string.ascii_letters + string.digits + "._ ")


def find_user(db, email):
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    if not order or not set(order) <= _VALID_ORDER:
        raise ValueError("invalid order")
    return [r[0] for r in db.execute(f"SELECT email FROM users ORDER BY {order}")]
