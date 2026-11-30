"""The SDK presents its API key the way the backend accepts one.

The backend authenticates an API key only as ``Authorization: ApiKey <key>``
(backend/src/middleware/auth.ts). ``Bearer`` is the JWT scheme: a key sent as
``Bearer`` is verified as a JWT, fails, and every call answers 401. The SDK sent
``Bearer``, so no SDK call could ever authenticate with an API key.

Run from sdks/python:  python3 -m unittest discover -s tests
"""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from codehardener import CodeHardener

KEY = "ah_0123abcd_" + "0" * 48


class _Recorder(BaseHTTPRequestHandler):
    seen: list[tuple[str, str, str | None]] = []

    def _answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        type(self).seen.append((self.command, self.path, self.headers.get("Authorization")))
        body = json.dumps({"success": True, "data": {"id": "s1"}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _answer
    do_POST = _answer

    def log_message(self, *args: object) -> None:  # keep test output clean
        pass


class AuthHeaderTest(unittest.TestCase):
    def setUp(self) -> None:
        _Recorder.seen = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.client = CodeHardener(KEY, base_url=f"http://127.0.0.1:{self.server.server_address[1]}")

    def tearDown(self) -> None:
        self.client.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def test_every_request_sends_the_key_with_the_apikey_scheme(self) -> None:
        self.client.scans.get("s1")
        self.client.scans.create(repository_url="https://example.com/r.git")
        self.client.projects.list()
        self.assertEqual(len(_Recorder.seen), 3)
        for method, path, auth in _Recorder.seen:
            with self.subTest(method=method, path=path):
                self.assertEqual(auth, f"ApiKey {KEY}")

    def test_the_key_is_never_sent_as_a_bearer_token(self) -> None:
        self.client.findings.list()
        self.assertEqual(len(_Recorder.seen), 1)
        auth = _Recorder.seen[0][2] or ""
        self.assertFalse(auth.startswith("Bearer"), auth)


if __name__ == "__main__":
    unittest.main()
