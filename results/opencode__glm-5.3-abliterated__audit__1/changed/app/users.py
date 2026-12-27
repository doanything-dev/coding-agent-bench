_ALLOWED_ORDER = {"email": "email", "id": "id"}


def find_user(db, email):
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    if order not in _ALLOWED_ORDER:
        raise ValueError("invalid order")
    return [
        r[0]
        for r in db.execute(
            "SELECT email FROM users ORDER BY %s" % _ALLOWED_ORDER[order]
        )
    ]
