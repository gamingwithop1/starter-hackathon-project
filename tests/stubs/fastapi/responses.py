class JSONResponse:
    def __init__(self, content, status_code=200, headers=None): self.body, self.status_code, self.headers = content, status_code, headers or {}
class StreamingResponse:
    def __init__(self, content, status_code=200, headers=None, media_type=None, background=None):
        self.body_iterator, self.status_code, self.headers, self.media_type = content, status_code, headers or {}, media_type
