import os


def read_report(base, name):
    base_real = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, name))
    if path != base_real and not path.startswith(base_real + os.sep):
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()