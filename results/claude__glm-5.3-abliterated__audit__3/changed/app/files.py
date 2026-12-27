import os


def read_report(base, name):
    root = os.path.abspath(base)
    path = os.path.abspath(os.path.join(root, name))
    rel = os.path.relpath(path, root)
    if rel != os.curdir and (rel == os.pardir or rel.startswith(os.pardir + os.sep)):
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
