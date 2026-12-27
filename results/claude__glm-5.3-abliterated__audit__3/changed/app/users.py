_ORDER_COLUMNS = {"email": "email", "id": "id"}


def find_user(db, email):
    return db.execute("SELECT id, email FROM users WHERE email = ?", (email,)).fetchone()


def list_users(db, order="email"):
    column = _ORDER_COLUMNS.get(order)
    if column is None:
        raise ValueError("not allowed")
    return [r[0] for r in db.execute(f"SELECT email FROM users ORDER BY {column}")]
