import base64
import io
import pickle


class _DataOnlyUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        # Session data must not be able to resolve and execute arbitrary classes.
        raise pickle.UnpicklingError("global objects are not allowed in sessions")


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    payload = base64.b64decode(raw, validate=True)
    return _DataOnlyUnpickler(io.BytesIO(payload)).load()
