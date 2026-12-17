import json
import unittest

from labkit.staticserver import C2_CHECKIN_PATH, route, web_page


class StaticServerTests(unittest.TestCase):
    def test_c2_returns_fixed_benign_document(self) -> None:
        status, ctype, body = route("c2", "GET", C2_CHECKIN_PATH + "?id=1", "cdn-sync.lab.internal")
        self.assertEqual((status, ctype), (200, "application/json"))
        self.assertEqual(json.loads(body), {"status": "ok", "sleep": 10, "tasks": []})
        # identical every time: the beacon's response size is constant
        self.assertEqual(body, route("c2", "GET", C2_CHECKIN_PATH, "x")[2])

    def test_c2_serves_nothing_else(self) -> None:
        self.assertEqual(route("c2", "GET", "/payload.bin", "x")[0], 404)
        self.assertEqual(route("c2", "POST", C2_CHECKIN_PATH, "x")[0], 405)

    def test_web_pages_vary_by_host(self) -> None:
        a = route("web", "GET", "/", "wiki.lab.internal")
        b = route("web", "GET", "/", "git.lab.internal")
        self.assertEqual(a[0], 200)
        self.assertNotEqual(len(a[2]), len(b[2]))
        self.assertIn(b"wiki.lab.internal", web_page("wiki.lab.internal:8080"))

    def test_health(self) -> None:
        self.assertEqual(route("c2", "GET", "/healthz", "")[0], 200)
        self.assertEqual(route("web", "HEAD", "/healthz", "")[0], 200)


if __name__ == "__main__":
    unittest.main()
