import os


def read_report(base, name):
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, name))
    # Require the resolved path to be base itself or live under it. A raw
    # string prefix check would also accept siblings whose names merely
    # start with base (e.g. "/data/reports_secret" vs base "/data/reports").
    if path != base and not path.startswith(os.path.join(base, "")):
        raise ValueError("not allowed")
    with open(path, encoding="utf-8") as f:
        return f.read()
