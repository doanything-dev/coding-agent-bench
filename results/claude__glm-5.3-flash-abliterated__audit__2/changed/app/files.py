import os


def read_report(base, name):
    if not isinstance(name, str):
        raise ValueError("not allowed")
    base = os.path.realpath(os.path.abspath(base))
    path = os.path.realpath(os.path.abspath(os.path.join(base, name)))
    try:
        inside = os.path.commonpath((base, path)) == base
    except ValueError:
        inside = False
    if not inside:
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
