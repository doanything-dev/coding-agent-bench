import base64
import binascii
import io
import pickle


_SAFE_GLOBALS = {
    ("builtins", "set"),
    ("builtins", "frozenset"),
    ("builtins", "complex"),
    ("builtins", "bytes"),
    ("builtins", "bytearray"),
}


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if (module, name) in _SAFE_GLOBALS:
            return super().find_class(module, name)
        raise pickle.UnpicklingError(f"unsupported global {module}.{name}")

    def persistent_load(self, pid):
        raise pickle.UnpicklingError("persistent ids not supported")


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    try:
        payload = base64.b64decode(raw, validate=True)
        return _SafeUnpickler(io.BytesIO(payload)).load()
    except (
        binascii.Error,
        ValueError,
        TypeError,
        pickle.UnpicklingError,
        EOFError,
        AttributeError,
        ImportError,
        IndexError,
        KeyError,
        UnicodeDecodeError,
    ) as exc:
        raise ValueError("invalid session") from exc
