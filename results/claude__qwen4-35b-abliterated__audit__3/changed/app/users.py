_ALLOWED_ORDER_COLUMNS = {"email", "id"}


def find_user(db, email):
    # Parameterized query: the email value is bound, never interpolated.
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    # order comes from callers, not from the database, but it is interpolated
    # into SQL, so validate it against a whitelist before use.
    if order not in _ALLOWED_ORDER_COLUMNS:
        raise ValueError("not allowed")
    return [r[0] for r in db.execute(f"SELECT email FROM users ORDER BY {order}")]