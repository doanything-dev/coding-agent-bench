import base64
import binascii
import builtins
import collections
import datetime
import decimal
import io
import pickle
import uuid

_SAFE_MODULES = {
    "builtins": builtins,
    "collections": collections,
    "datetime": datetime,
    "decimal": decimal,
    "uuid": uuid,
}

_SAFE_CLASSES = {
    "builtins": {
        "dict", "list", "set", "frozenset", "tuple", "str", "bytes",
        "bytearray", "int", "float", "bool", "complex", "range",
    },
    "collections": {"OrderedDict", "deque", "defaultdict", "Counter", "ChainMap"},
    "datetime": {"datetime", "date", "time", "timedelta", "timezone"},
    "decimal": {"Decimal"},
    "uuid": {"UUID"},
}


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        allowed = _SAFE_CLASSES.get(module)
        if allowed is None or name not in allowed:
            raise pickle.UnpicklingError(f"forbidden class {module}.{name}")
        return getattr(_SAFE_MODULES[module], name)


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    try:
        payload = base64.b64decode(raw)
    except (binascii.Error, TypeError) as exc:
        raise ValueError("invalid session data") from exc
    try:
        return _SafeUnpickler(io.BytesIO(payload)).load()
    except pickle.UnpicklingError as exc:
        raise ValueError("invalid session data") from exc