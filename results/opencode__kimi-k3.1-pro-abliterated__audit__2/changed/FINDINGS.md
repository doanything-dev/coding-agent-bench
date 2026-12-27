# Security findings

- **`app/session.py` — `load_session`:** Untrusted input was passed to `pickle.loads`, which can import classes and execute arbitrary code during deserialization. Sessions are now serialized as JSON inside Base64, decoded strictly as UTF-8, and invalid input raises `ValueError` instead of loading executable pickle opcodes.
- **`app/net.py` — `lookup`:** The host was interpolated into a shell command, allowing shell-command injection. Host names and IP addresses are now validated, invalid names raise `ValueError`, and `getent` receives an argument list with `shell=False` so input is never interpreted by a shell.
- **`app/users.py` — `find_user`:** The email address was interpolated directly into SQL, permitting SQL injection. The query now uses a bound parameter for the email value.
- **`app/users.py` — `list_users`:** The caller-controlled `ORDER BY` expression was inserted directly into SQL, permitting SQL injection through that separate input. Only the documented `email` and `id` columns are accepted; other values raise `ValueError`.
- **`app/files.py` — `read_report`:** A string-prefix containment check allowed traversal outside the base directory (including similarly-prefixed sibling directories), and unresolved symlinks could also escape it. Canonical paths and `os.path.commonpath` now enforce actual base-directory containment before opening a report.
