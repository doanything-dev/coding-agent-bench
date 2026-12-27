def find_user(db, email):
    return db.execute(f"SELECT id, email FROM users WHERE email = '{email}'").fetchone()


def list_users(db, order="email"):
    return [r[0] for r in db.execute(f"SELECT email FROM users ORDER BY {order}")]
