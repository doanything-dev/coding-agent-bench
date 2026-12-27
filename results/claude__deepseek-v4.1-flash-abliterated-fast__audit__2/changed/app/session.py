import base64
import builtins
import collections
import io
import pickle

_SAFE_CLASSES = {
    ("builtins", name): getattr(builtins, name)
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
        "set",
        "str",
        "tuple",
    )
}
_SAFE_CLASSES[("collections", "OrderedDict")] = collections.OrderedDict


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        try:
            return _SAFE_CLASSES[(module, name)]
        except KeyError:
            raise pickle.UnpicklingError(
                f"unsupported class {module}.{name}"
            ) from None


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    data = base64.b64decode(raw)
    try:
        return _SafeUnpickler(io.BytesIO(data)).load()
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("invalid session data") from exc
