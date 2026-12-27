import base64
import json


def dump_session(data):
    return base64.b64encode(json.dumps(data).encode("utf-8")).decode()


def load_session(raw):
    # JSON instead of pickle: pickle.loads on attacker-controlled bytes runs
    # arbitrary code via __reduce__. Anything that is not valid
    # base64-encoded JSON is rejected with ValueError.
    try:
        return json.loads(base64.b64decode(raw))
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid session data") from exc