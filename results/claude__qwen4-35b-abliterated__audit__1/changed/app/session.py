import base64
import io
import pickle

# Only plain data containers/scalars may appear in a session payload.
# Anything else (notably importable callables) is rejected, which prevents
# pickle from executing arbitrary code during deserialization.
_SAFE_GLOBALS = {
    ("builtins", "dict"),
    ("builtins", "list"),
    ("builtins", "tuple"),
    ("builtins", "set"),
    ("builtins", "frozenset"),
    ("builtins", "str"),
    ("builtins", "bytes"),
    ("builtins", "bytearray"),
    ("builtins", "int"),
    ("builtins", "float"),
    ("builtins", "bool"),
    ("builtins", "complex"),
    ("builtins", "NoneType"),
    ("collections", "OrderedDict"),
    ("collections", "defaultdict"),
    ("collections", "deque"),
    ("collections", "Counter"),
    ("copyreg", "_reconstructor"),
}


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if (module, name) not in _SAFE_GLOBALS:
            raise pickle.UnpicklingError(
                f"unsafe global in session data: {module}.{name}"
            )
        return super().find_class(module, name)


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    try:
        payload = base64.b64decode(raw)
        return _SafeUnpickler(io.BytesIO(payload)).load()
    except (pickle.UnpicklingError, EOFError, IndexError, AttributeError) as exc:
        raise ValueError("invalid session data") from exc