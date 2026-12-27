import re

from .errors import RuleError

MODIFIERS = ("contains", "startswith", "endswith", "re")


def compile_selection(selection):
    if isinstance(selection, list):
        parts = [compile_selection(s) for s in selection]
        return lambda e: any(p(e) for p in parts)
    if not isinstance(selection, dict):
        raise RuleError("bad selection")
    parts = [compile_key(k, v) for k, v in selection.items()]
    return lambda e: all(p(e) for p in parts)


def compile_key(key, value):
    field, *mods = key.split("|")
    every = bool(mods) and mods[-1] == "all"
    if every:
        mods.pop()
    if len(mods) > 1 or any(m not in MODIFIERS for m in mods):
        raise RuleError(f"unknown modifier in {key}")
    tests = [compile_value(v, mods[0] if mods else "") for v in (value if isinstance(value, list) else [value])]
    return lambda e: (all if every else any)(t(e.get(field)) for t in tests)


def compile_value(value, mod):
    if value is None:
        return lambda x: x is None
    text = str(value)
    if mod == "re":
        try:
            rx = re.compile(text)
        except re.error as ex:
            raise RuleError(str(ex)) from ex
        return lambda x: x is not None and rx.search(str(x)) is not None
    body = ".*".join(re.escape(p) for p in text.split("*"))
    pre = ".*" if mod in ("contains", "endswith") else ""
    post = ".*" if mod in ("contains", "startswith") else ""
    rx = re.compile(pre + body + post, re.I | re.S)
    return lambda x: x is not None and rx.fullmatch(str(x)) is not None
