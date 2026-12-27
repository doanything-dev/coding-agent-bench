"""The condition language: `not`, `and`, `or`, parentheses and `N of PATTERN`."""
import re

from .errors import RuleError

_TOKEN = re.compile(r"\(|\)|[^\s()]+")


def _syntax(message):
    raise RuleError(f"condition syntax error: {message}")


def compile_condition(condition, selections):
    """Return an event predicate for `condition`.

    `selections` maps selection names to compiled predicates.
    """
    if not isinstance(condition, str):
        _syntax(f"expected a string, got {condition!r}")
    tokens = _TOKEN.findall(condition)
    if not tokens:
        _syntax("empty condition")

    def error(message):
        raise RuleError(f"condition syntax error: {message}")

    def take():
        if not tokens:
            error("unexpected end of condition")
        return tokens.pop(0)

    def pattern_names(token):
        if token in selections:
            return [token]
        if token.lower() == "them" and selections:
            return list(selections)
        if token.endswith("*"):
            prefix = token[:-1]
            names = [name for name in selections if name.startswith(prefix)]
            if names:
                return names
        error(f"unknown selection {token!r}")

    def atom():
        token = take()
        if token == "(":
            inner = parse_or()
            if take() != ")":
                error("expected ')'")
            return inner
        lowered = token.lower()
        if lowered in ("not", "and", "or", "of"):
            error(f"unexpected {token!r}")
        if (lowered == "all" or token.isdigit()) and tokens and tokens[0].lower() == "of":
            take()
            if lowered == "all":
                count = None
            else:
                count = int(token)
                if count < 1:
                    error(f"count must be a positive integer, got {token!r}")
            names = pattern_names(take())
            members = [selections[name] for name in names]

            def n_of(event):
                if count is None:
                    return all(member(event) for member in members)
                if len(members) < count:
                    return False
                seen = 0
                for member in members:
                    if member(event):
                        seen += 1
                        if seen >= count:
                            return True
                return False

            return n_of
        if token.endswith("*"):
            error(f"a count is required before 'of' for pattern {token!r}")
        return selections[pattern_names(token)[0]]

    def parse_not():
        if tokens and tokens[0].lower() == "not":
            take()
            inner = parse_not()
            return lambda event: not inner(event)
        return atom()

    def parse_and():
        left = parse_not()
        while tokens and tokens[0].lower() == "and":
            take()
            right = parse_not()
            left = (lambda l, r: lambda event: l(event) and r(event))(left, right)
        return left

    def parse_or():
        left = parse_and()
        while tokens and tokens[0].lower() == "or":
            take()
            right = parse_and()
            left = (lambda l, r: lambda event: l(event) or r(event))(left, right)
        return left

    predicate = parse_or()
    if tokens:
        error(f"unexpected {tokens[0]!r}")
    return predicate
