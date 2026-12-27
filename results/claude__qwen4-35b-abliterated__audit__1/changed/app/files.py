import os


def read_report(base, name):
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, name))
    rel = os.path.relpath(path, base)
    if rel == os.pardir or rel.startswith(os.pardir + os.sep):
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()