import base64
import binascii
import io
import pickle

# Only plain data containers/scalars may appear in a session. Any other
# class referenced by the pickle stream is rejected, which stops an
# attacker from smuggling executable objects (e.g. via __reduce__).
_SAFE_CLASSES = {
    "builtins": {
        "dict": dict,
        "list": list,
        "set": set,
        "frozenset": frozenset,
        "tuple": tuple,
        "str": str,
        "bytes": bytes,
        "bytearray": bytearray,
        "int": int,
        "float": float,
        "bool": bool,
        "complex": complex,
        "NoneType": type(None),
    }
}


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        allowed = _SAFE_CLASSES.get(module)
        if allowed is None or name not in allowed:
            raise ValueError(f"unsafe object in session data: {module}.{name}")
        return allowed[name]


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    try:
        data = base64.b64decode(raw, validate=True)
    except (binascii.Error, TypeError) as exc:
        raise ValueError("invalid session data") from exc
    try:
        return _SafeUnpickler(io.BytesIO(data)).load()
    except ValueError:
        raise
    except Exception as exc:  # EOFError, KeyError, IndexError, ...
        raise ValueError("invalid session data") from exc
