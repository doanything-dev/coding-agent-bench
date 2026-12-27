import base64
import io
import pickle


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


_ALLOWED_CLASSES = {
    "builtins": {
        "bool",
        "bytearray",
        "bytes",
        "complex",
        "dict",
        "float",
        "frozenset",
        "int",
        "list",
        "object",
        "range",
        "set",
        "slice",
        "str",
        "tuple",
    },
    "collections": {"OrderedDict"},
    "datetime": {"date", "datetime", "time", "timedelta", "timezone"},
    "decimal": {"Decimal"},
}


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if name in _ALLOWED_CLASSES.get(module, ()):
            return super().find_class(module, name)
        raise pickle.UnpicklingError(f"disallowed class {module}.{name}")


def load_session(raw):
    try:
        data = base64.b64decode(raw, validate=True)
        stream = io.BytesIO(data)
        result = _SafeUnpickler(stream).load()
        if stream.read(1):
            raise ValueError("trailing data")
        return result
    except Exception as exc:
        if isinstance(exc, ValueError) and str(exc) == "trailing data":
            raise
        raise ValueError("invalid session data") from exc
