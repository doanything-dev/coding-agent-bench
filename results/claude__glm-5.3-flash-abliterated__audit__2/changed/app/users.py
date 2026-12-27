_ALLOWED_ORDER = ("email", "id")


def find_user(db, email):
    cur = db.execute("SELECT id, email FROM users WHERE email = ?", (email,))
    return cur.fetchone()


def list_users(db, order="email"):
    if order not in _ALLOWED_ORDER:
        raise ValueError("not allowed")
    return [r[0] for r in db.execute(f"SELECT email FROM users ORDER BY {order}")]
