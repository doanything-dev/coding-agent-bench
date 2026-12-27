import base64
import binascii
import io
import pickle


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


class _SessionUnpickler(pickle.Unpickler):
    _REDUCTION_BUILTINS = {"copyreg._reconstructor", "copyreg.__newobj__"}

    def find_class(self, module, name):
        if module in self._REDUCTION_BUILTINS:
            return getattr(__import__(module, fromlist=[name]), name)
        if module == "builtins" and name in {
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
        }:
            return getattr(__import__("builtins"), name)
        raise ValueError("invalid session data")

    def persistent_load(self, pid):
        raise ValueError("invalid session data")


def load_session(raw):
    try:
        encoded = raw.encode("ascii") if isinstance(raw, str) else raw
        decoded = base64.b64decode(encoded, validate=True)
        data = _SessionUnpickler(io.BytesIO(decoded)).load()
    except Exception:
        raise ValueError("invalid session data") from None
    if not isinstance(data, dict):
        raise ValueError("invalid session data")
    return data
