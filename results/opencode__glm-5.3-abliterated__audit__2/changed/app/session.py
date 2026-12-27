import base64
import binascii
import json


def dump_session(data):
    return base64.b64encode(json.dumps(data).encode()).decode()


def load_session(raw):
    try:
        return json.loads(base64.b64decode(raw, validate=True).decode())
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("not allowed") from exc
