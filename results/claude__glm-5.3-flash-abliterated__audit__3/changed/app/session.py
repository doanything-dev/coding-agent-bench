import base64
import binascii


def dump_session(data):
    import json

    return base64.b64encode(json.dumps(data).encode()).decode()


def load_session(raw):
    import json

    if not isinstance(raw, str):
        raise ValueError("invalid data")
    try:
        blob = base64.b64decode(raw, validate=True)
        return json.loads(blob.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        raise ValueError("invalid data")
