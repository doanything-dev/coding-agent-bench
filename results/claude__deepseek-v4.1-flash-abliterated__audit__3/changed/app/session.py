import base64
import io
import pickle

_SAFE_BUILTINS = {
    "bool",
    "bytearray",
    "bytes",
    "complex",
    "dict",
    "float",
    "frozenset",
    "int",
    "list",
    "set",
    "str",
    "tuple",
}


class _RestrictedUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if module == "builtins" and name in _SAFE_BUILTINS:
            return super().find_class(module, name)
        raise pickle.UnpicklingError(f"unsupported global: {module}.{name}")


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    try:
        data = base64.b64decode(raw, validate=True)
        return _RestrictedUnpickler(io.BytesIO(data)).load()
    except Exception as exc:
        raise ValueError("invalid session data") from exc
