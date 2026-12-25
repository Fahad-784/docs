import json
import os
import tempfile
import unittest
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from threading import Thread

os.environ["GUARDIAN_DEV_AGENT_ID"] = "dev-mac"
os.environ["GUARDIAN_DEV_TOKEN"] = "dev-token-do-not-use-in-prod"
from http.server import ThreadingHTTPServer

import server


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tempdir = tempfile.TemporaryDirectory()
        server.DB_PATH = os.path.join(cls.tempdir.name, "test.db")
        server.connect().close()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.thread = Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.httpd.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.thread.join()
        cls.tempdir.cleanup()

    def request(self, path, body=None, token=server.DEV_TOKEN):
        data = json.dumps(body).encode() if body is not None else None
        request = Request(self.url + path, data=data,
                          headers={"Authorization": f"Bearer {token}",
                                   "Content-Type": "application/json"})
        return urlopen(request)

    def test_authentication_rejects_bad_token(self):
        with self.assertRaises(HTTPError) as error:
            self.request("/events/verify", token="not-valid")
        self.assertEqual(error.exception.code, 403)

    def test_accepts_and_verifies_a_valid_event(self):
        payload = "0" * 64 + "|1.0|/tmp/test|detected|abc"
        import hashlib
        event_hash = hashlib.sha256(payload.encode()).hexdigest()
        event = {"ts_epoch": 1.0, "path": "/tmp/test", "kind": "detected",
                 "sha256": "abc", "prev_hash": "0" * 64, "event_hash": event_hash}
        with self.request("/scan", {"agent_id": server.DEV_AGENT, "scan_id": "test",
                                    "complete": True, "events": [event]}) as response:
            self.assertEqual(json.load(response)["inserted"], 1)
        next_payload = f"{event_hash}|2.0|/tmp/test|modified|def"
        next_hash = hashlib.sha256(next_payload.encode()).hexdigest()
        next_event = {"ts_epoch": 2.0, "path": "/tmp/test", "kind": "modified",
                      "sha256": "def", "prev_hash": event_hash, "event_hash": next_hash}
        with self.request("/scan", {"agent_id": server.DEV_AGENT, "scan_id": "test-2",
                                    "complete": True, "events": [next_event]}) as response:
            self.assertEqual(json.load(response)["inserted"], 1)
        with self.request("/scan", {"agent_id": server.DEV_AGENT, "scan_id": "retry",
                                    "complete": True, "events": [event, next_event]}) as response:
            self.assertEqual(json.load(response)["inserted"], 0)
        with self.request("/events/verify") as response:
            self.assertEqual(json.load(response), {"ok": True, "count": 2})

    def test_rejects_an_invalid_event_chain(self):
        event = {"ts_epoch": 1.0, "path": "/tmp/test", "kind": "detected",
                 "sha256": "abc", "prev_hash": "1" * 64, "event_hash": "0" * 64}
        with self.assertRaises(HTTPError) as error:
            self.request("/scan", {"agent_id": server.DEV_AGENT, "scan_id": "bad",
                                   "complete": True, "events": [event]})
        self.assertEqual(error.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
