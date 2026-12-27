import os


def read_report(base, name):
    path = os.path.join(base, name)
    if not os.path.realpath(path).startswith(os.path.realpath(base) + os.sep) \
            and os.path.realpath(path) != os.path.realpath(base):
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
