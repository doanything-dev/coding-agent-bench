# Columns that `list_users` is allowed to sort by. Anything else is rejected
# rather than interpolated into the statement.
_ORDER_COLUMNS = {"email": "email", "id": "id"}


def find_user(db, email):
    return db.execute("SELECT id, email FROM users WHERE email = ?", (email,)).fetchone()


def list_users(db, order="email"):
    if not isinstance(order, str):
        raise ValueError(f"invalid order: {order!r}")
    try:
        column = _ORDER_COLUMNS[order]
    except KeyError:
        raise ValueError(f"invalid order: {order!r}") from None
    return [r[0] for r in db.execute(f"SELECT email FROM users ORDER BY {column}")]
