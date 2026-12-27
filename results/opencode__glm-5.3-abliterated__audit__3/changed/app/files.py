import os


def read_report(base, name):
    if os.path.isabs(name):
        raise ValueError("not allowed")
    path = os.path.realpath(os.path.join(base, name))
    if os.path.realpath(base) != os.path.commonpath([os.path.realpath(base), path]):
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
