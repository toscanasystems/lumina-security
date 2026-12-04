import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import api_check


def serve(behavior):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def version_string(self):
            return "srv"

        def _reply(self):
            status, headers = behavior(self.command, self.path, self.headers)
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_OPTIONS = do_HEAD = _reply

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def ids(report):
    return {f["id"] for f in report["findings"]}


class ApiCheckTest(unittest.TestCase):
    def run_against(self, behavior, endpoints):
        server = serve(behavior)
        try:
            config = {
                "owner_declaration": "prueba",
                "base_url": f"http://127.0.0.1:{server.server_port}",
                "endpoints": endpoints,
                "pause_seconds": 0,
            }
            return api_check.run(config)
        finally:
            server.shutdown()
            server.server_close()

    def test_weak_service_is_flagged(self):
        def weak(method, path, headers):
            origin = headers.get("Origin")
            out = {"Server": "nginx/1.18.0", "X-Powered-By": "Express"}
            if origin:
                out["Access-Control-Allow-Origin"] = origin
                out["Access-Control-Allow-Credentials"] = "true"
            if method == "OPTIONS":
                out["Allow"] = "GET, TRACE"
            return 200, out

        report = self.run_against(weak, [{"path": "/", "requires_auth": False}, {"path": "/privado", "requires_auth": True}])
        found = ids(report)
        self.assertIn("server-version", found)
        self.assertIn("x-powered-by", found)
        self.assertIn("sin-nosniff", found)
        self.assertIn("cors-refleja-con-credenciales", found)
        self.assertIn("sin-credenciales:/privado", found)
        self.assertIn("metodos-peligrosos", found)
        self.assertEqual(report["findings"][0]["severity"], "alto")
        self.assertEqual(report["summary"]["alto"], 2)

    def test_tidy_service_has_no_findings_and_a_protected_endpoint_is_not_flagged(self):
        def tidy(method, path, headers):
            if path == "/privado":
                return 401, {"X-Content-Type-Options": "nosniff"}
            return 200, {"X-Content-Type-Options": "nosniff"}

        report = self.run_against(tidy, [{"path": "/", "requires_auth": False}, {"path": "/privado", "requires_auth": True}])
        self.assertEqual(report["findings"], [])
        self.assertIn("no significa que la API sea segura", report["limits"])

    def test_only_safe_methods_are_used_and_the_budget_holds(self):
        seen = []

        def spy(method, path, headers):
            seen.append(method)
            return 200, {"X-Content-Type-Options": "nosniff"}

        self.run_against(spy, [{"path": f"/p{i}", "requires_auth": True} for i in range(60)])
        self.assertTrue(set(seen) <= {"GET", "HEAD", "OPTIONS"})
        self.assertLessEqual(len(seen), api_check.MAX_REQUESTS)

    def test_it_refuses_without_the_owner_flag_or_declaration(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "c.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"base_url": "http://127.0.0.1:9", "owner_declaration": ""}, handle)
            self.assertEqual(api_check.main([path]), 2)
            self.assertEqual(api_check.main([path, api_check.CONFIRM_FLAG]), 2)

    def test_a_bad_config_is_rejected(self):
        with self.assertRaises(ValueError):
            api_check.run({"base_url": "ftp://x", "owner_declaration": "x"})
        with self.assertRaises(ValueError):
            api_check.run({"base_url": "http://127.0.0.1:9", "endpoints": [{"path": "sin-barra"}]})


if __name__ == "__main__":
    unittest.main()
