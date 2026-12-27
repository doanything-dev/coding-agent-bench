import os


def read_report(base, name):
    # Resolve both paths so '..' components are expanded before the check.
    base_abs = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base_abs, name))
    # A symlink inside base pointing outside base must not be followed.
    if not (path == base_abs or path.startswith(base_abs + os.sep)):
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()