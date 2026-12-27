import base64
import json

_SCALARS = (str, int, float, bool, type(None))


def _check(value):
    """Reject anything the text format cannot bring back unchanged (bytes,
    tuples, set, non-string dict keys, subclasses...)."""
    if type(value) in _SCALARS:
        return
    if type(value) is list:
        for item in value:
            _check(item)
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise TypeError("session keys must be str")
            _check(item)
        return
    raise TypeError(
        "sessions may only contain dicts, lists, str, int, float, bool and None"
    )


def _non_finite(token):
    # Only ever called for the three non-standard constants this module writes.
    return {"Infinity": float("inf"), "-Infinity": float("-inf"), "NaN": float("nan")}[token]


def dump_session(data):
    if type(data) is not dict:
        raise TypeError("a session must be a dict")
    _check(data)
    text = json.dumps(data, allow_nan=True)
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def load_session(raw):
    # Sessions come from the client, so they are untrusted: decode data, never
    # unpickle it. `raw` is parsed strictly, so no bytes beyond the alphabet
    # (padding, whitespace...) are tolerated.
    try:
        data = json.loads(base64.b64decode(raw, validate=True), parse_constant=_non_finite)
    except (ValueError, TypeError, RecursionError):
        raise ValueError("invalid session") from None
    if type(data) is not dict:
        raise ValueError("invalid session")
    return data
