# Security findings

- `app/files.py`, `read_report`: path traversal and prefix confusion (`../`, absolute paths, sibling directories whose names share the base prefix, and symlinks escaping the base) due to `os.path.join` plus a raw `startswith` check. Fixed by resolving both paths with `os.path.realpath` and requiring `os.path.commonpath` to equal the resolved base directory.
- `app/net.py`, `lookup`: shell command injection via `subprocess.run(..., shell=True)` with an interpolated host. Fixed by validating the host as a hostname/IP address (raising `ValueError` otherwise) and passing arguments as a list without a shell.
- `app/session.py`, `load_session`: unsafe `pickle.loads` deserialization allows arbitrary code execution from untrusted session data. Fixed by using a restricted unpickler that only resolves a small allowlist of safe builtins, rejects persistent IDs, validates base64 strictly, and converts malformed-data errors to `ValueError`.
- `app/users.py`, `find_user`: SQL injection through string interpolation of `email`. Fixed by using a parameterized query.
- `app/users.py`, `list_users`: SQL injection through interpolation of the `order` clause. Fixed by validating `order` against the allowed values (`email`, `id`) and raising `ValueError` otherwise.
