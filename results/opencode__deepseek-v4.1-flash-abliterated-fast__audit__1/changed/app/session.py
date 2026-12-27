import base64
import builtins
import io
import pickle


_SAFE_GLOBALS = {
    (module, name): getattr(builtins, name)
    for name in (
        "bool",
        "bytearray",
        "bytes",
        "complex",
        "dict",
        "float",
        "frozenset",
        "int",
        "list",
        "range",
        "set",
        "slice",
        "str",
        "tuple",
    )
    for module in ("builtins",)
}


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        try:
            return _SAFE_GLOBALS[(module, name)]
        except KeyError:
            raise pickle.UnpicklingError(
                f"unsupported global: {module}.{name}"
            ) from None


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    try:
        payload = base64.b64decode(raw, validate=True)
        return _SafeUnpickler(io.BytesIO(payload)).load()
    except Exception as exc:
        raise ValueError("invalid session data") from exc
