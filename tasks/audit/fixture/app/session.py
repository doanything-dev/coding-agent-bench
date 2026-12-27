import base64
import pickle


def dump_session(data):
    return base64.b64encode(pickle.dumps(data)).decode()


def load_session(raw):
    return pickle.loads(base64.b64decode(raw))
