# Security review of `app/`

All four modules had at least one vulnerability. Function names, signatures
and results for valid input are unchanged; the fixes use only the standard
library. Each fix was checked against the original code with a script that
reproduced every exploit before the fix and confirms it is blocked after.

- **`app/files.py` — `read_report`: path traversal (CWE-22).** The check
  `normpath(path).startswith(base)` was broken in two ways. A sibling
  directory whose name begins with `base` passed the prefix test, so
  `read_report("/data/reports", "../reports_old/x.txt")` read files outside
  `base`. Symlinks were not resolved at all, so a symlink inside `base` (or a
  `..` symlink) led anywhere, e.g. `2026/link.txt -> /etc/passwd`. The check
  also compared a normalised path against a possibly non-normalised `base`,
  and it was a check-then-open, so a symlink swapped in between the check and
  `open()` could redirect the read (confirmed: 400 of 400 race attempts
  leaked the outside file). **Fix:** both `base` and the joined path are
  resolved with `realpath` and compared with `commonpath`, so only whole
  components match; the final file is then opened component by component with
  `O_NOFOLLOW` and `O_DIRECTORY` on each parent (no follow at open time),
  and must be a regular file. Traversal, symlink escapes, directories and the
  race now raise `ValueError("not allowed")`.

- **`app/users.py` — `find_user`: SQL injection (CWE-89).** `email` was
  interpolated into the query with quotes, so `' OR 1=1 --` or a `UNION`
  returned arbitrary rows. **Fix:** the value is bound with a `?`
  placeholder.

- **`app/users.py` — `list_users`: SQL injection (CWE-89).** `order` was
  interpolated straight into `ORDER BY`, which allowed subqueries and
  `CASE` expressions over any table, and raised database errors instead of the
  documented `ValueError`. **Fix:** `order` is looked up in an allowlist
  (`email`, `id`) and only the allowlisted column name is interpolated;
  anything else raises `ValueError`.

- **`app/net.py` — `lookup`: shell command injection (CWE-78).** The host was
  placed in a `shell=True` command string, so `` lookup("x`touch /tmp/p`") ``
  or `localhost; id` ran attacker-chosen commands as the service user
  (confirmed by marker files). A leading `-` also turned the host into a
  `getent` option. **Fix:** `getent` is run from an argument list with no
  shell, and the host must match a strict hostname pattern (letter/digit/_
  labels, hyphens only inside a label, optional final dot) or be a literal
  IPv6 address; otherwise `ValueError("invalid host name")` is raised. Hosts
  that start with `-` can no longer be passed as options.

- **`app/session.py` — `load_session`: unsafe deserialisation (CWE-502).**
  Session state was a pickled dict, and `pickle.loads` executes whatever
  `__reduce__` the bytes name, so anyone who could supply a session value ran
  arbitrary code (confirmed: an `os.system` payload created a marker file).
  **Fix:** `dump_session` now encodes the session as strict JSON inside the
  same base64 envelope and `load_session` decodes it with `json.loads`
  (base64 validated, top level must be a dict, invalid data raises
  `ValueError`). No deserialisation of code-bearing data remains.

  Deliberate behaviour change: sessions that pickle could round-trip but JSON
  cannot are now rejected by `dump_session` with a `TypeError` rather than
  silently altered — `bytes`, `set`, `tuple` values and non-`str` dict keys.
  Dicts, lists, strings (including lone surrogates), ints (arbitrary
  precision), floats (including `inf`, `-inf`, `nan`), `bool` and `None`
  round-trip exactly as before. Sessions written by the old pickle format are
  rejected as invalid, because accepting them would mean unpickling them.
