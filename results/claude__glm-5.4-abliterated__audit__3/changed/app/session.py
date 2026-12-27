import base64
import binascii
import json


def _is_plain_data(value):
    """True if `value` survives a JSON round trip unchanged."""
    if isinstance(value, dict):
        return all(isinstance(k, str) and _is_plain_data(v) for k, v in value.items())
    if isinstance(value, list):
        return all(_is_plain_data(v) for v in value)
    return value is None or isinstance(value, (str, int, float))


def _reject_constant(name):
    raise ValueError("invalid session data")


def dump_session(data):
    if not isinstance(data, dict) or not _is_plain_data(data):
        raise ValueError("session data must be a dict of plain values")
    encoded = json.dumps(data, allow_nan=False).encode("utf-8")
    return base64.b64encode(encoded).decode()


def load_session(raw):
    try:
        decoded = base64.b64decode(raw, validate=True).decode("utf-8")
        data = json.loads(decoded, parse_constant=_reject_constant)
    except (TypeError, ValueError, binascii.Error, RecursionError) as exc:
        raise ValueError("invalid session data") from exc
    if not isinstance(data, dict):
        raise ValueError("invalid session data")
    return data
