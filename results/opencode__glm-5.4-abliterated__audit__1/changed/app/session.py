import base64
import json


def dump_session(data):
    return base64.b64encode(json.dumps(data).encode("utf-8")).decode()


def load_session(raw):
    # JSON, not pickle: unpickling attacker-controlled bytes lets the caller
    # run arbitrary code. Every failure here (bad base64, bad UTF-8, bad JSON)
    # raises a ValueError, as the contract requires.
    payload = base64.b64decode(raw, validate=True).decode("utf-8")
    return json.loads(payload)
