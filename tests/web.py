"""An imaginary web: no test goes on the real one."""

import hashlib
import json

from whatwillrun.fetch import Fetched


class FakeWeb:
    """`pages` maps an address to a body, an error word, or a function of the program that asks."""

    def __init__(self, pages=None):
        self.pages = dict(pages or {})
        self.asked = []
        self.headers = {}

    def get(self, url, agent="", headers=None):
        self.asked.append((url, agent))
        self.headers[url] = headers or {}
        body = self.pages.get(url)
        if callable(body):
            body = body(agent)
        if body is None:
            return Fetched(url, url, 404, error="http_404")
        if isinstance(body, Exception):
            return Fetched(url, url, 0, error=str(body))
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        data = body.encode() if isinstance(body, str) else body
        return Fetched(url, url, 200, data, hashlib.sha256(data).hexdigest(), len(data), True)
