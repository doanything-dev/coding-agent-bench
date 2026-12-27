def find_user(db, email):
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    if order not in {"email", "id"}:
        raise ValueError("invalid sort column")
    return [r[0] for r in db.execute(f"SELECT email FROM users ORDER BY {order}")]
