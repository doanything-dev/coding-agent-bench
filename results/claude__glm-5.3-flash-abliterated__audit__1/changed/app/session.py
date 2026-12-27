import base64
import json


def dump_session(data):
    return base64.b64encode(json.dumps(data).encode()).decode()


def load_session(raw):
    data = json.loads(base64.b64decode(raw).decode())
    if not isinstance(data, dict):
        raise ValueError("invalid data")
    return data
