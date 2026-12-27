import base64
import binascii
import io
import pickle


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


class _SafeUnpickler(pickle.Unpickler):
    _ALLOWED = {
        ("builtins", "dict"),
        ("builtins", "list"),
        ("builtins", "tuple"),
        ("builtins", "set"),
        ("builtins", "frozenset"),
        ("builtins", "str"),
        ("builtins", "int"),
        ("builtins", "float"),
        ("builtins", "bool"),
        ("builtins", "bytes"),
        ("builtins", "complex"),
        ("collections", "OrderedDict"),
        ("datetime", "datetime"),
        ("datetime", "date"),
        ("datetime", "time"),
        ("datetime", "timedelta"),
        ("datetime", "timezone"),
        ("decimal", "Decimal"),
    }

    def find_class(self, module, name):
        if (module, name) not in self._ALLOWED:
            raise pickle.UnpicklingError(f"unsupported global: {module}.{name}")
        return super().find_class(module, name)


def load_session(raw):
    if not isinstance(raw, (str, bytes, bytearray)):
        raise ValueError("invalid session data")
    try:
        return _SafeUnpickler(
            io.BytesIO(base64.b64decode(raw, validate=True))
        ).load()
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid session data") from exc
    except Exception as exc:
        raise ValueError("invalid session data") from exc
