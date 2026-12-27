import os


def read_report(base, name):
    base_real = os.path.realpath(base)
    path = os.path.join(base_real, name)
    target = os.path.realpath(path)
    if os.path.commonpath([base_real, target]) != base_real:
        raise ValueError("not allowed")
    with open(target, encoding="utf-8") as f:
        return f.read()
