import base64
import binascii
import io
import pickle


class _SessionUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        # Session data must not be able to import and execute arbitrary globals.
        raise pickle.UnpicklingError("global objects are not allowed in sessions")


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    try:
        decoded = base64.b64decode(raw, validate=True)
        data = _SessionUnpickler(io.BytesIO(decoded)).load()
    except (
        ValueError,
        TypeError,
        AttributeError,
        ImportError,
        IndexError,
        binascii.Error,
        EOFError,
        pickle.PickleError,
    ):
        raise ValueError("invalid session") from None
    if not isinstance(data, dict):
        raise ValueError("invalid session")
    return data
