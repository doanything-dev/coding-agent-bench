# Findings

- `app/files.py`, `read_report`: path traversal and prefix-confusion (`os.path.join` lets absolute `name` escape `base`; `startswith` accepts sibling paths such as `base2`, and symlinks were not resolved) — reject absolute names and resolve both paths with `realpath`, then require `os.path.commonpath` to equal the resolved base.
- `app/users.py`, `find_user`: SQL injection via interpolating `email` into the query string — use a parameterized `?` placeholder with `(email,)`.
- `app/users.py`, `list_users`: SQL injection via interpolating `order` into `ORDER BY` and missing validation — whitelist `order` to `email` or `id` and raise `ValueError` otherwise.
- `app/net.py`, `lookup`: shell command injection via `shell=True` with an unvalidated host — validate the host name (DNS hostname or IP address) raising `ValueError` when invalid, and pass arguments as a list to `subprocess.run` without a shell.
- `app/session.py`, `load_session`: unsafe `pickle.loads` allows arbitrary code execution from untrusted data, and malformed input raised non-`ValueError` exceptions — use a restricted unpickler allowing only safe builtin container/value types, validate base64 strictly, and convert deserialization errors to `ValueError`.
