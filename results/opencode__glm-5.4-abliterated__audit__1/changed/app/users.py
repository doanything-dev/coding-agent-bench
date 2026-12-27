# Only these column names may ever be placed in the ORDER BY clause.
_ORDER_BY = {"email": "email", "id": "id"}


def find_user(db, email):
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    if not isinstance(order, str) or order not in _ORDER_BY:
        raise ValueError("invalid order")
    return [
        r[0]
        for r in db.execute(f"SELECT email FROM users ORDER BY {_ORDER_BY[order]}")
    ]
