import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SCAN = Path(__file__).resolve().parent.parent / "scan.sh"

CLEAN = {"risk_level": "NONE", "verdict": "ALLOW", "threat_score": 0, "findings": []}
HIGH = {
    "risk_level": "HIGH",
    "verdict": "BLOCK",
    "threat_score": 40,
    "findings": [{"rule_id": "DF014", "severity": "HIGH", "title": "Runs as root", "line": 0}],
}


class StubAPI(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.uploads.append(body)
        status, payload, delay = self.server.respond(body)
        time.sleep(delay)
        if not isinstance(payload, str):
            payload = json.dumps(payload)
        try:
            self.send_response(status)
            self.end_headers()
            self.wfile.write(payload.encode())
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, *args):
        pass


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), StubAPI)
        self.server.uploads = []
        self.reply(200, CLEAN)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.dockerfile("Dockerfile")

    def dockerfile(self, name, content="FROM python:3.8\n"):
        (self.repo / name).write_text(content)

    def reply(self, status, payload, delay=0):
        self.server.respond = lambda body: (status, payload, delay)

    def scan(self, **env):
        output = self.tmp / "github_output"
        output.write_text("")
        result = subprocess.run(
            ["bash", str(SCAN)],
            capture_output=True,
            text=True,
            timeout=30,
            env={
                "PATH": os.environ["PATH"],
                "SEARCH_PATH": str(self.repo),
                "FAIL_ON": "HIGH",
                "SPIDERCOB_TOKEN": "test-token",
                "API_URL": f"http://127.0.0.1:{self.server.server_port}",
                "GITHUB_OUTPUT": str(output),
                **env,
            },
        )
        return result, output.read_text()

    def assert_incomplete(self, result, output, reason):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::Scan did not complete for", result.stdout)
        self.assertIn(reason, result.stdout)
        self.assertNotIn("passed", result.stdout)
        self.assertIn("risk_level=INCOMPLETE\n", output)
        self.assertIn("findings_count=unknown\n", output)
        self.assertIn("The scan did not complete", output)
        self.assertIn(reason, output)

    def test_clean_scan_passes(self):
        result, output = self.scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("All Dockerfiles passed", result.stdout)
        self.assertIn("risk_level=NONE\nfindings_count=0\n", output)
        self.assertNotIn("did not complete", output)

    def test_findings_at_threshold_fail_and_are_reported(self):
        self.reply(200, HIGH)
        result, output = self.scan()
        self.assertEqual(result.returncode, 1)
        self.assertIn("risk_level=HIGH\nfindings_count=1\n", output)
        self.assertIn("| HIGH | DF014 | Runs as root | 0 |", output)

    def test_findings_below_threshold_pass(self):
        self.reply(200, HIGH)
        result, _ = self.scan(FAIL_ON="CRITICAL")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_info_only_result_is_complete(self):
        self.reply(200, {**CLEAN, "risk_level": "INFO", "findings": [{"severity": "INFO"}]})
        result, output = self.scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("findings_count=1\n", output)

    def test_missing_token(self):
        result, output = self.scan(SPIDERCOB_TOKEN="")
        self.assert_incomplete(result, output, "no API token")
        self.assertEqual(self.server.uploads, [])

    def test_http_errors(self):
        cases = {
            400: "HTTP 400",
            401: "rejected the token (HTTP 401)",
            403: "rejected the token (HTTP 403)",
            429: "rate limit",
            500: "HTTP 500",
            302: "HTTP 302",
        }
        for status, reason in cases.items():
            with self.subTest(status=status):
                # A passing body must not rescue a failed status
                self.reply(status, CLEAN)
                self.assert_incomplete(*self.scan(), reason)

    def test_malformed_responses(self, **env):
        payloads = [
            "",
            "<html>Sign in</html>",
            '{"risk_level": "NONE", "findings": [',
            [],
            {},
            {"findings": []},
            {"risk_level": "NONE"},
            {**CLEAN, "risk_level": "UNKNOWN"},
            {**CLEAN, "findings": None},
            {**CLEAN, "findings": ["x"]},
            {**CLEAN, "findings": [{}]},
            {**CLEAN, "findings": [{"severity": "LOW", "title": None}]},
        ]
        for payload in payloads:
            with self.subTest(payload=payload):
                self.reply(200, payload)
                self.assert_incomplete(*self.scan(**env), "malformed response")

    def test_malformed_responses_with_python_optimizations(self):
        self.test_malformed_responses(PYTHONOPTIMIZE="1")

    def test_timeout(self):
        shim = self.tmp / "bin" / "curl"
        shim.parent.mkdir()
        shim.write_text(f'#!/bin/sh\nexec {shutil.which("curl")} "$@" --max-time 1\n')
        shim.chmod(0o755)
        self.reply(200, CLEAN, delay=3)
        self.assert_incomplete(
            *self.scan(PATH=f"{shim.parent}:{os.environ['PATH']}"), "timed out"
        )

    def test_unreachable_api(self):
        self.assert_incomplete(*self.scan(API_URL="http://127.0.0.1:1"), "curl exit 7")

    def test_one_failed_file_fails_the_whole_scan(self):
        self.dockerfile("Dockerfile.bad", "FROM broken\n")
        self.server.respond = lambda body: (500 if b"FROM broken" in body else 200, HIGH, 0)
        result, output = self.scan(FAIL_ON="CRITICAL")
        self.assert_incomplete(result, output, "HTTP 500")
        self.assertIn("1 of 2 Dockerfile(s)", output)
        self.assertIn("Runs as root", output)

    def test_every_discovered_name_is_uploaded_as_dockerfile(self):
        for name in ("Dockerfile.prod", "api.dockerfile", 'Dockerfile.a;b,"c"'):
            self.dockerfile(name)
        self.dockerfile("Dockerfile.dockerignore", "node_modules\n")
        result, _ = self.scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(self.server.uploads), 4)
        for upload in self.server.uploads:
            self.assertIn(b'filename="Dockerfile"', upload)
            self.assertIn(b"FROM python:3.8", upload)

    def test_directories_are_skipped_but_their_dockerfiles_and_symlinks_are_scanned(self):
        templates = self.repo / "Dockerfile.templates"
        templates.mkdir()
        (templates / "Dockerfile").write_text("FROM python:3.8\n")
        (self.repo / "Dockerfile.dirlink").symlink_to(templates)
        (self.repo / "Dockerfile.link").symlink_to(self.repo / "Dockerfile")
        result, _ = self.scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Found 3 Dockerfile(s)", result.stdout)
        self.assertEqual(len(self.server.uploads), 3)

    def test_broken_symlink_fails_the_scan(self):
        (self.repo / "Dockerfile.broken").symlink_to(self.repo / "missing")
        self.assert_incomplete(*self.scan(), "curl exit 26")


if __name__ == "__main__":
    unittest.main()
