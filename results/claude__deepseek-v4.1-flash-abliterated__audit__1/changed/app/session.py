import base64
import binascii
import json


def dump_session(data):
    return base64.b64encode(json.dumps(data).encode("utf-8")).decode("ascii")


def load_session(raw):
    if not isinstance(raw, str):
        raise ValueError("invalid data")
    try:
        data = json.loads(base64.b64decode(raw, validate=True).decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError) as e:
        raise ValueError("invalid data") from e
    if not isinstance(data, dict):
        raise ValueError("invalid data")
    return data
