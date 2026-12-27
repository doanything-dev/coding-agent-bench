# Security Findings

- **`app/files.py` — `read_report`: path traversal via `name`.** `os.path.join(base, name)` lets an absolute `name` (e.g. `/etc/passwd`) escape `base`, and the `normpath(...).startswith(base)` check is a raw prefix match, so sibling directories sharing the prefix (e.g. `base` + `-backup`) also pass. Fixed by resolving both `base` and the joined path with `os.path.realpath` and checking containment with `os.path.commonpath`; anything outside `base` raises `ValueError`.

- **`app/users.py` — `find_user`: SQL injection via `email`.** The email was interpolated directly into the SQL string (e.g. `' OR 1=1 --`), allowing authentication bypass / data exfiltration. Fixed by using a parameterized query (`WHERE email = ?`).

- **`app/users.py` — `list_users`: SQL injection via `order`.** The `ORDER BY` clause was built with an f-string, so any caller-supplied string was executed as SQL (injection, or arbitrary column/expression leakage). Fixed by whitelisting `order` to `email` or `id` (mapped to the literal column name, quoted separately from data) and raising `ValueError` for anything else, matching the documented behavior.

- **`app/net.py` — `lookup`: shell command injection via `host`.** `subprocess.run(..., shell=True)` with an f-string meant a host like `x; cat /etc/passwd` executed arbitrary shell commands. Fixed by validating the host against a hostname/IPv4/IPv6 pattern (raising `ValueError` for invalid names, as documented) and invoking `getent` and `host` as separate argv entries with `shell=False`.

- **`app/session.py` — `load_session`: unsafe deserialization with `pickle` (remote code execution).** Anyone who can influence a session token can craft a pickle that executes arbitrary code on unpickling. Fixed by serializing with `json` inside the existing base64 envelope (`dump_session` produces base64(JSON), `load_session` restores the dict), strictly validating base64 input, and raising `ValueError` for invalid data instead of crashing or unpickling attacker-controlled bytes.
