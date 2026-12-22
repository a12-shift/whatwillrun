"""An imaginary web: no test goes on the real one."""

import hashlib
import json
from urllib.parse import urlencode

from whatwillrun.fetch import Fetched


class FakeWeb:
    """`pages` maps an address to a body, an error word, or a function of the program that asks.

    A form that is sent is written after the address, like a search: https://site/api?name=value
    """

    def __init__(self, pages=None):
        self.pages = dict(pages or {})
        self.asked = []
        self.headers = {}

    def get(self, url, agent="", headers=None, form=None):
        url += f"?{urlencode(form)}" if form else ""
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
