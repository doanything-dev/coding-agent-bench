_ORDERS = {
    "email": "email",
    "id": "id",
}


def find_user(db, email):
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    if not isinstance(order, str) or order not in _ORDERS:
        raise ValueError("invalid order")
    return [
        r[0]
        for r in db.execute(f"SELECT email FROM users ORDER BY {_ORDERS[order]}")
    ]
