# Security Findings

- **`app/files.py` — `read_report` — Path traversal (broken prefix check).** The check `normpath(path).startswith(base)` lets names like `../data2/x` escape `base` (any sibling directory whose path begins with the same prefix passes), and `base` itself was not normalized. **Fix:** normalize both `base` and the joined path with `os.path.abspath`, then compare with `os.path.commonpath([base, path]) == base`; raise `ValueError("not allowed")` otherwise.

- **`app/users.py` — `find_user` — SQL injection.** The email was interpolated directly into the query with an f-string, so input like `' OR 1=1 --` matched arbitrary rows or broke the query. **Fix:** use a parameterized query (`WHERE email = ?` with `(email,)`).

- **`app/users.py` — `list_users` — SQL injection via the `order` parameter.** `order` was interpolated into `ORDER BY ...`, allowing injected SQL (e.g. `id; DROP TABLE users`), despite the documented contract that only `email` or `id` is valid. **Fix:** validate against the whitelist `{"email", "id"}` and raise `ValueError` for anything else before interpolating a safe column name.

- **`app/net.py` — `lookup` — Shell command injection.** The host was interpolated into `getent hosts {host}` run with `shell=True`, so input like `x; cat /etc/passwd` executed arbitrary shell commands. **Fix:** validate the host against a hostname pattern (alphanumerics, dots, hyphens, max 253 chars, `ValueError` otherwise) and run `subprocess.run(["getent", "hosts", host], shell=False)`.

- **`app/session.py` — `load_session` — Arbitrary code execution via `pickle`.** `pickle.loads` on user-controlled base64 input executes embedded Python bytecode, letting an attacker run arbitrary code. **Fix:** serialize with `json.dumps`/`json.loads` instead of pickle; `load_session` now raises `ValueError` on invalid base64 or malformed JSON.
