import importlib.util


def load_handler(path):
    src = open(path).read()
    mod = importlib.util.module_from_spec(importlib.util.spec_from_file_location("handler", path))
    exec(compile(src, path, "exec"), mod.__dict__)
    return mod.handler
