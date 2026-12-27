# Findings

- **app/files.py — `read_report`**: The `startswith(base)` check allowed sibling directories whose names share the base prefix (e.g. base `/reports` and path `/reports-secret/x`), and symlinks inside `base` could point outside it. Fixed by resolving both paths with `os.path.realpath` and checking containment with `os.path.commonpath`.
- **app/net.py — `lookup`**: The host was interpolated into a shell command with `shell=True`, allowing shell command injection. Fixed by validating the host name (raising `ValueError` for invalid names, per the documented contract) and passing arguments as a list without a shell.
- **app/session.py — `load_session`**: `pickle.loads` deserialized arbitrary data, allowing arbitrary code execution via crafted pickles. Fixed by using a restricted `Unpickler` that only permits safe built-in data/container types, and by validating base64 input (converting decoding/unpickling errors to `ValueError`).
- **app/users.py — `find_user`**: The email was interpolated into the SQL query, allowing SQL injection. Fixed by using a parameterized query.
- **app/users.py — `list_users`**: The `order` argument was interpolated directly into the `ORDER BY` clause, allowing SQL injection. Fixed by accepting only `email` or `id` (raising `ValueError` otherwise), mapping to a known column, and interpolating only the mapped value.
