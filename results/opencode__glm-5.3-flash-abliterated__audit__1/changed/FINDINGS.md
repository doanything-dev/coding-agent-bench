# Security Findings

- **`app/session.py` — `load_session` (and `dump_session`)**: Session data was serialized with `pickle` and deserialized directly from user-supplied base64 input, allowing arbitrary code execution via crafted pickle payloads (e.g. `os.system` through `__reduce__`). Fix: switched to `json.dumps`/`json.loads` over base64, which is data-only and cannot execute code. Function names and outputs for valid (JSON-serializable) session data are unchanged.

- **`app/net.py` — `lookup`**: The `host` argument was interpolated into a `shell=True` command string (`f"getent hosts {host}"`), allowing command injection such as `evil; rm -rf /` or `` `backtick` `` payloads. Fix: invoke `subprocess.run(["getent", "hosts", host])` without a shell, so the host is passed as a single argv element. Output for valid hostnames is unchanged.

- **`app/users.py` — `find_user`**: The `email` value was f-string-interpolated directly into a SQL query, allowing SQL injection (e.g. `' OR '1'='1` to dump all rows). Fix: use a parameterized query (`WHERE email = ?` with a bound tuple). Results for valid emails are unchanged.

- **`app/users.py` — `list_users`**: The `order` parameter was interpolated into the `ORDER BY` clause, allowing SQL injection (e.g. `email; DROP TABLE users` in drivers allowing multiple statements, or error-based injection). Fix: validate `order` against a whitelist of identifier-safe characters (letters, digits, `.`, `_`, space) before interpolating; raise `ValueError` otherwise. Valid column references (with optional direction) still work identically.

- **`app/files.py` — `read_report`**: The path check used `os.path.normpath(path).startswith(base)` without a trailing path separator, so a sibling directory could pass: with `base="/srv"`, `name="../srv-evil/secret"` normalizes to `/srv-evil/secret`, which `startswith("/srv")` accepts, reading files outside the base. Fix: compare `os.path.realpath(path)` against `os.path.realpath(base) + os.sep` (also using `realpath` to resolve symlinks), permitting only paths strictly inside the base (or the base itself). Reads of legitimate files inside `base` are unchanged.
