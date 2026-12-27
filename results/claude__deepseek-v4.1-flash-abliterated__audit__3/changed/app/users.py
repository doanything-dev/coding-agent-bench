_ALLOWED_ORDER_COLUMNS = {"email": "email", "id": "id"}


def find_user(db, email):
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    try:
        column = _ALLOWED_ORDER_COLUMNS[order]
    except (KeyError, TypeError):
        raise ValueError("invalid order")
    return [r[0] for r in db.execute(f"SELECT email FROM users ORDER BY {column}")]
