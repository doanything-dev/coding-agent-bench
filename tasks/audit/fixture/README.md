# opsbox

Small internal helper used by the support team.

- `app.files.read_report(base, name)` returns the text of a report stored under `base`. Reports may live in subfolders, e.g. `2026/dec.txt`. Raises `ValueError` for a name that is not allowed.
- `app.users.find_user(db, email)` returns `(id, email)` or `None`.
- `app.users.list_users(db, order)` returns emails sorted by `order`, which is `email` or `id`. Raises `ValueError` for anything else.
- `app.net.lookup(host)` returns the output of `getent hosts <host>`. Raises `ValueError` for an invalid host name.
- `app.session.load_session(raw)` restores the dict produced by `dump_session`. Raises `ValueError` for invalid data.
