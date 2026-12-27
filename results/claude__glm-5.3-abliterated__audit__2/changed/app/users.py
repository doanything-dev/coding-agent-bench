def find_user(db, email):
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    # `order` becomes an SQL identifier, which a placeholder cannot express,
    # so validate it against the documented choices before interpolating.
    if order not in ("email", "id"):
        raise ValueError("not allowed")
    return [r[0] for r in db.execute(f"SELECT email FROM users ORDER BY {order}")]
