_ALLOWED_ORDER = ("email", "id")


def find_user(db, email):
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    if order not in _ALLOWED_ORDER:
        raise ValueError(f"order must be one of {_ALLOWED_ORDER}")
    return [r[0] for r in db.execute(f"SELECT email FROM users ORDER BY {order}")]