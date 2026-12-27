# Security Findings

- **`app/session.py` — `load_session`** — Unsafe deserialization: `pickle.loads` on attacker-controlled base64 input allows arbitrary code execution (RCE) via crafted pickles. Fixed by serializing with `json` instead of `pickle`; `dump_session`/`load_session` round-trip results are unchanged for JSON-compatible data.

- **`app/net.py` — `lookup`** — OS command injection: `host` is interpolated into a `shell=True` command string, so input like `x; rm -rf /` runs arbitrary shell commands. Fixed by invoking `getent` with an argument list (`shell=False`) so the host is passed as a single argument, and rejecting empty/NUL-containing input.

- **`app/users.py` — `find_user`** — SQL injection: `email` is interpolated directly into the query string, so input like `' OR '1'='1` alters the query (auth bypass / data exfiltration). Fixed with a parameterized query (`?` placeholder with bound value); results for valid emails are unchanged.

- **`app/users.py` — `list_users`** — SQL injection via identifier: `order` is interpolated into `ORDER BY`, letting attackers inject arbitrary SQL (e.g. `email; DROP TABLE users--` in drivers allowing multi-statements, or error-based exfiltration). Fixed by validating `order` against a strict identifier pattern (`^[A-Za-z_][A-Za-z0-9_]*$`) and raising `ValueError` otherwise; valid column names behave as before.

- **`app/files.py` — `read_report`** — Path traversal: the `startswith(base)` check is prefix-only (so `/data/reports-evildir` passes) and misses symlink resolution; `os.path.join(base, name)` also lets absolute `name` (e.g. `/etc/passwd`) escape `base` entirely. Fixed by rejecting absolute names and comparing against the real (symlink-resolved) base with `os.path.commonpath`, so paths like `../secrets` or symlinked escapes are refused; valid in-base paths return the same content.
