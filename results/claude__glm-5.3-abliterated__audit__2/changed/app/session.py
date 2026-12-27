import base64
import builtins
import io
import pickle

# Unpickling attacker-supplied data with the default unpickler executes
# arbitrary code (a pickle can name any global and call it), so restrict
# loading to the plain built-in data types a session is made of.
_SAFE_TYPES = (
    "bool", "bytes", "bytearray", "complex", "dict", "float", "frozenset",
    "int", "list", "range", "set", "str", "tuple",
)


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if module in ("builtins", "__builtin__") and name in _SAFE_TYPES:
            return getattr(builtins, name)
        raise pickle.UnpicklingError(f"global '{module}.{name}' is not allowed")


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    try:
        return _SafeUnpickler(io.BytesIO(base64.b64decode(raw))).load()
    except Exception as exc:
        raise ValueError("invalid session data") from exc
