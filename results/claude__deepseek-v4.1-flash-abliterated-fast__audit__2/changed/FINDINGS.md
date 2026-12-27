# Security findings

- `app/files.py`, `read_report`: path traversal — `normpath(path).startswith(base)` is a string-prefix check, so `../base_evil/x.txt` (sibling dir sharing the base prefix), absolute paths, and symlinks escaping `base` all passed. Fix: resolve both paths with `os.path.realpath` and require `os.path.commonpath([base, path]) == base`.
- `app/users.py`, `find_user`: SQL injection — `email` was interpolated into the query string. Fix: use a parameterized query (`?` placeholder with an allow-list of values).
- `app/users.py`, `list_users`: SQL injection — `order` was interpolated unvalidated into `ORDER BY`. Fix: validate `order` against the allow-list `("email", "id")` and raise `ValueError` otherwise.
- `app/net.py`, `lookup`: OS command injection — `host` was interpolated into a `shell=True` command. Fix: validate `host` as a hostname/IPv4/IPv6 (raise `ValueError` if invalid) and run `getent` via an argument list without `shell=True`.
- `app/session.py`, `load_session`: insecure deserialization — `pickle.loads` on untrusted input allows arbitrary code execution via `__reduce__`. Fix: use a restricted `pickle.Unpickler` subclass whose `find_class` only permits plain built-in container/scalar types (plus `collections.OrderedDict`), raising `ValueError` for unsupported classes or invalid data.
