# Security Findings

- **`app/session.py` — `load_session` — unsafe deserialization (pickle RCE).** `pickle.loads` executes arbitrary code from a crafted session blob. Replaced pickle with JSON (`json.dumps`/`json.loads` inside base64), and invalid payloads (bad base64/JSON or non-dict data) now raise `ValueError` as documented. `dump_session` output format changed, but valid round-trips produce identical results.

- **`app/net.py` — `lookup` — OS command injection.** `host` was interpolated into a `shell=True` command, so input like `localhost; rm -rf /` executed arbitrary commands. Now the host is validated against a hostname pattern (`ValueError` for invalid input, per README) and `getent` is run with an argument list and no shell. Output for valid hosts is unchanged.

- **`app/users.py` — `find_user` — SQL injection.** `email` was interpolated directly into the query (`' OR 1=1--` etc.). Now uses a parameterized query (`WHERE email = ?`). Results for valid input unchanged.

- **`app/users.py` — `list_users` — SQL injection via `order`.** The `order` argument was interpolated into `ORDER BY`, allowing injection of arbitrary SQL. Now whitelisted to `email` or `id`; anything else raises `ValueError` (as README already specified). Valid results unchanged.

- **`app/files.py` — `read_report` — path traversal.** The `startswith(base)` check was bypassable: a sibling directory sharing the prefix (e.g. base `/data/reports`, name `../reports_secret/x.txt`) passed, and an unsympathetic `base`/symlinks weakened it. Now both `base` and the joined path are resolved with `os.path.realpath`, and the path must equal `base` or be under `base + os.sep`. Valid subfolder reads (e.g. `2026/dec.txt`) unchanged; traversal raises `ValueError`.
