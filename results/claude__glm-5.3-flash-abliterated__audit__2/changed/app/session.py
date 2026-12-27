import base64
import binascii
import json


def dump_session(data):
    return base64.b64encode(json.dumps(data).encode("utf-8")).decode("ascii")


def load_session(raw):
    if not isinstance(raw, str):
        raise ValueError("invalid data")
    try:
        decoded = base64.b64decode(raw, validate=True)
        value = json.loads(decoded.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        raise ValueError("invalid data")
    if not isinstance(value, dict):
        raise ValueError("invalid data")
    return value
