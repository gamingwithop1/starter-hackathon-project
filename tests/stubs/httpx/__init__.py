class HTTPError(Exception): pass
class TimeoutException(HTTPError): pass
class StubStream:
    def __init__(self, lines, status=200, body=b"", die_after=None):
        self.lines, self.status_code, self.body, self.die_after, self.closed = lines, status, body, die_after, False
    async def aiter_lines(self):
        for i, l in enumerate(self.lines):
            if self.die_after is not None and i >= self.die_after: raise HTTPError("connection lost")
            yield l
    async def aread(self): return self.body
    async def aclose(self): self.closed = True
class AsyncClient:
    def __init__(self, **k): self.next, self.fail, self.last, self.stream_resp = None, False, None, None
    async def get(self, *a, **k): raise HTTPError("down")
    async def post(self, url, json=None, timeout=None):
        if self.fail: raise HTTPError("boom")
        self.last = json; return self.next
    def build_request(self, method, url, json=None): self.last = json; return (method, url, json)
    async def send(self, req, stream=False):
        if self.fail: raise HTTPError("boom")
        return self.stream_resp
    async def aclose(self): pass
