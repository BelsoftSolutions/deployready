import pickle


def load_features(path):
    with open(path, "rb") as fh:
        return pickle.load(fh)
