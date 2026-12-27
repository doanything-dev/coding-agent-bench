def find_user(db, email):
    return db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email,)
    ).fetchone()


def list_users(db, order="email"):
    columns = {"email": "email", "id": "id"}
    if order not in columns:
        raise ValueError("invalid order")
    return [
        r[0]
        for r in db.execute(f"SELECT email FROM users ORDER BY {columns[order]}")
    ]
