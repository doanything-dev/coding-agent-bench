_ORDER_COLUMNS = {"email", "id"}


def find_user(db, email):
    # Parameterized query: the email value is bound by the driver instead
    # of being interpolated into the SQL string (prevents SQL injection).
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    # ORDER BY identifiers cannot be parameterized, so restrict the value
    # to a known whitelist of column names.
    if order not in _ORDER_COLUMNS:
        raise ValueError("order must be one of: " + ", ".join(sorted(_ORDER_COLUMNS)))
    return [r[0] for r in db.execute(f"SELECT email FROM users ORDER BY {order}")]
