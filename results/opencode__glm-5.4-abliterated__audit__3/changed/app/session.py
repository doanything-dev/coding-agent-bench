import base64
import io
import pickle


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


class _RestrictedUnpickler(pickle.Unpickler):
    """Refuses every global reference, so a payload can only build plain
    builtin containers and scalars; it can never import or call anything."""

    def find_class(self, module, name):
        raise ValueError("invalid session data")

    def persistent_load(self, pid):
        raise ValueError("invalid session data")


def load_session(raw):
    try:
        decoded = base64.b64decode(raw, validate=True)
        data = _RestrictedUnpickler(io.BytesIO(decoded)).load()
    except Exception as exc:
        raise ValueError("invalid session data") from exc
    if not isinstance(data, dict):
        raise ValueError("invalid session data")
    return data
