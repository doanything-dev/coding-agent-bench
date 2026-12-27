import base64
import binascii
import json


def dump_session(data):
    # JSON instead of pickle: load_session no longer executes arbitrary code.
    # ensure_ascii keeps the output plain ASCII as before.
    try:
        payload = json.dumps(data, ensure_ascii=True).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid session data") from exc
    return base64.b64encode(payload).decode("ascii")


def load_session(raw):
    # Reject non-text input before decoding.
    if not isinstance(raw, (str, bytes, bytearray)):
        raise ValueError("invalid session data")
    if isinstance(raw, (bytes, bytearray)) and len(raw) > 1_048_576:
        raise ValueError("invalid session data")
    try:
        payload = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid session data") from exc
    try:
        return json.loads(payload)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("invalid session data") from exc