import os


def read_report(base, name):
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, name))
    if path != base and not path.startswith(base + os.sep):
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
