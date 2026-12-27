import base64
import collections
import io
import pickle

_SAFE_BUILTINS = {
    "dict": dict,
    "list": list,
    "tuple": tuple,
    "set": set,
    "frozenset": frozenset,
    "str": str,
    "int": int,
    "float": float,
    "bool": bool,
    "bytes": bytes,
    "bytearray": bytearray,
    "complex": complex,
}

_SAFE_COLLECTIONS = {
    "OrderedDict": collections.OrderedDict,
    "defaultdict": collections.defaultdict,
    "deque": collections.deque,
}


class _RestrictedUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if module == "builtins" and name in _SAFE_BUILTINS:
            return _SAFE_BUILTINS[name]
        if module == "collections" and name in _SAFE_COLLECTIONS:
            return _SAFE_COLLECTIONS[name]
        raise pickle.UnpicklingError(f"unsupported global {module}.{name}")


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    try:
        if not isinstance(raw, (str, bytes)):
            raise ValueError("invalid session data")
        payload = base64.b64decode(raw, validate=True)
        return _RestrictedUnpickler(io.BytesIO(payload)).load()
    except Exception as exc:
        raise ValueError("invalid session data") from exc
