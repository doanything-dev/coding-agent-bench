_ORDERINGS = {"email": "email", "id": "id"}


def find_user(db, email):
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    # ORDER BY cannot take a bound parameter, so the column name is chosen
    # from a fixed allowlist instead of being interpolated from caller input.
    if not isinstance(order, str) or order not in _ORDERINGS:
        raise ValueError("invalid order")
    column = _ORDERINGS[order]
    return [
        r[0]
        for r in db.execute(f"SELECT email FROM users ORDER BY {column}")
    ]
