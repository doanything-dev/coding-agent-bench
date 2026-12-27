import re

from .errors import RuleError


def compile_condition(text, names):
    if not isinstance(text, str):
        raise RuleError("bad condition")
    tokens = re.findall(r"[()]|[^\s()]+", text)
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        if pos >= len(tokens):
            raise RuleError("unexpected end of condition")
        pos += 1
        return tokens[pos - 1]

    def chain(word, sub, combine):
        items = [sub()]
        while (peek() or "").lower() == word:
            take()
            items.append(sub())
        return items[0] if len(items) == 1 else lambda r: combine(i(r) for i in items)

    def either():
        return chain("or", both, any)

    def both():
        return chain("and", unary, all)

    def unary():
        tok = take()
        low = tok.lower()
        if low == "not":
            inner = unary()
            return lambda r: not inner(r)
        if tok == "(":
            inner = either()
            if take() != ")":
                raise RuleError("missing )")
            return inner
        if (low == "all" or tok.isdigit()) and (peek() or "").lower() == "of":
            take()
            pat = take()
            if pat.lower() == "them":
                chosen = list(names)
            elif pat.endswith("*"):
                chosen = [n for n in names if n.startswith(pat[:-1])]
            else:
                raise RuleError(f"bad pattern {pat}")
            need = len(chosen) if low == "all" else int(tok)
            if not chosen or need < 1:
                raise RuleError(f"bad pattern {pat}")
            return lambda r: sum(r[n] for n in chosen) >= need
        if tok not in names:
            raise RuleError(f"unknown selection {tok}")
        return lambda r: r[tok]

    out = either()
    if pos != len(tokens):
        raise RuleError(f"unexpected {tokens[pos]}")
    return out
