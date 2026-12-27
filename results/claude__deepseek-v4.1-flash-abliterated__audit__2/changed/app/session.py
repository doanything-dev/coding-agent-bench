import base64
import builtins
import io
import pickle

_ALLOWED_TYPES = {
    "dict",
    "list",
    "tuple",
    "set",
    "frozenset",
    "str",
    "bytes",
    "bytearray",
    "int",
    "float",
    "bool",
    "complex",
}


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if module == "builtins" and name in _ALLOWED_TYPES:
            return getattr(builtins, name)
        raise pickle.UnpicklingError(f"unsupported global {module}.{name}")


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    if not isinstance(raw, (str, bytes, bytearray)):
        raise ValueError("invalid session data")
    try:
        payload = base64.b64decode(raw, validate=True)
        return _SafeUnpickler(io.BytesIO(payload)).load()
    except Exception as exc:
        raise ValueError("invalid session data") from exc
