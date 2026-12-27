import base64
import binascii
import io
import pickle

# Only plain data types may be reconstructed from a session. Any pickle that
# references a module-level global outside this table is rejected before it
# is imported or instantiated, which is what blocks code execution through
# __reduce__ / replace / find_class tricks.
_SAFE_BUILTINS = {
    "NoneType": type(None),
    "bool": bool,
    "int": int,
    "float": float,
    "complex": complex,
    "str": str,
    "bytes": bytes,
    "bytearray": bytearray,
    "list": list,
    "tuple": tuple,
    "dict": dict,
    "set": set,
    "frozenset": frozenset,
}


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if module == "builtins" and name in _SAFE_BUILTINS:
            return _SAFE_BUILTINS[name]
        raise ValueError(f"session data may not reference {module}.{name}")

    def persistent_load(self, pid):
        raise ValueError("persistent ids are not allowed in session data")


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    try:
        data = base64.b64decode(raw)
        return _SafeUnpickler(io.BytesIO(data)).load()
    except (
        TypeError,
        binascii.Error,
        EOFError,
        AttributeError,
        IndexError,
        ImportError,
        pickle.UnpicklingError,
    ) as e:
        raise ValueError("invalid session data") from e
