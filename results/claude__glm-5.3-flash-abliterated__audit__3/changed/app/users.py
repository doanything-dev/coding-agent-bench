_ORDERABLE_COLUMNS = ("email", "id")


def find_user(db, email):
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    if order not in _ORDERABLE_COLUMNS:
        raise ValueError("not allowed")
    return [r[0] for r in db.execute(f"SELECT email FROM users ORDER BY {order}")]
