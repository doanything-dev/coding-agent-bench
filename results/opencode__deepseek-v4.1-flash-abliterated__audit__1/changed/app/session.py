import base64
import binascii
import io
import pickle


class _SafeUnpickler(pickle.Unpickler):
    _SAFE_BUILTINS = {
        "set",
        "frozenset",
        "slice",
        "bytearray",
        "bytes",
        "complex",
        "dict",
        "list",
        "tuple",
        "str",
        "int",
        "float",
        "bool",
        "NoneType",
    }

    def find_class(self, module, name):
        if module == "builtins" and name in self._SAFE_BUILTINS:
            return super().find_class(module, name)
        raise pickle.UnpicklingError(f"unsupported class: {module}.{name}")


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    try:
        payload = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise ValueError("invalid session data") from exc
    try:
        return _SafeUnpickler(io.BytesIO(payload)).load()
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("invalid session data") from exc
