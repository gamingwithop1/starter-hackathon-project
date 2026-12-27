class FastAPI:
    def __init__(self, **kw): pass
    def get(self, *a, **k): return lambda f: f
    def post(self, *a, **k): return lambda f: f
class Request: pass
