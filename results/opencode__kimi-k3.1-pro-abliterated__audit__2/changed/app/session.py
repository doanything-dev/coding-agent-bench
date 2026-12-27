import base64
import binascii
import json


def dump_session(data):
    return base64.b64encode(json.dumps(data).encode("utf-8")).decode("ascii")


def load_session(raw):
    try:
        decoded = base64.b64decode(raw, validate=True)
        return json.loads(decoded.decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, ValueError, TypeError) as exc:
        raise ValueError("invalid session data") from exc
