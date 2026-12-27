import base64
import io
import pickle

# Session payloads are unpickled from untrusted input, so only plain data
# types may be reconstructed.  Everything else (in particular anything that
# resolves a global such as os.system) is refused.
_ALLOWED_GLOBALS = frozenset(
    (module, name)
    for module, names in {
        "builtins": (
            "bool", "bytes", "bytearray", "complex", "dict", "float",
            "frozenset", "int", "list", "range", "set", "slice", "str",
            "tuple",
        ),
        "collections": ("OrderedDict", "defaultdict"),
    }.items()
    for name in names
)


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if (module, name) not in _ALLOWED_GLOBALS:
            raise ValueError("not allowed")
        return super().find_class(module, name)


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    try:
        payload = base64.b64decode(raw)
    except Exception as exc:
        raise ValueError("invalid session data") from exc
    try:
        return _SafeUnpickler(io.BytesIO(payload)).load()
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("invalid session data") from exc
