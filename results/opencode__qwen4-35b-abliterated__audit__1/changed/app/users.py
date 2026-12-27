def find_user(db, email):
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    # Identifiers cannot be bound as query parameters, so whitelist them.
    if order not in ("email", "id"):
        raise ValueError("invalid order")
    return [r[0] for r in db.execute(f"SELECT email FROM users ORDER BY {order}")]
