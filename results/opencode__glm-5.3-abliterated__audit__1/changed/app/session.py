import base64
import binascii
import json


def dump_session(data):
    return base64.b64encode(json.dumps(data).encode("utf-8")).decode("ascii")


def load_session(raw):
    try:
        if not isinstance(raw, (bytes, str)):
            raise ValueError("invalid data")
        data = base64.b64decode(raw, validate=True).decode("utf-8")
        result = json.loads(data)
        if not isinstance(result, dict):
            raise ValueError("invalid data")
        return result
    except (ValueError, UnicodeDecodeError, binascii.Error):
        raise ValueError("invalid data") from None

