"""Regression checks for the DAST collector; no Docker or network required."""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import collect_dast as dast


class CollectorTests(unittest.TestCase):
    def test_nosniff_requires_exact_header_value(self):
        for header, accepted in [
            ("X-Content-Type-Options: nosniff", True),
            ("x-content-type-options: NoSnIfF", True),
            ("X-Content-Type-Options: nosniff-disabled", False),
            ("X-Other: X-Content-Type-Options: nosniff", False),
            ("Content-Type: application/json", False),
        ]:
            with self.subTest(header=header), tempfile.TemporaryDirectory() as output:
                scan = dast.Scan(Path(output), expect_fixed=True)
                scan.role = "anon"
                message = {"id": "1", "responseHeader": "HTTP/1.1 200 OK\r\n" + header + "\r\n",
                           "responseBody": "{}"}
                with patch.object(dast, "api", return_value={"sendRequest": [message]}):
                    if accepted:
                        scan.request("GET", "/health", 200)
                    else:
                        with self.assertRaisesRegex(RuntimeError, "Missing nosniff"):
                            scan.request("GET", "/health", 200)

    def lifecycle(self, cleanup_code=0, cleanup_timeout=False, startup_failure=False):
        def command(*args):
            if args[:2] == ("git", "rev-parse"):
                return "test-commit"
            if args[0] == "git":
                return ""
            if args[:2] == ("docker", "inspect"):
                return json.dumps([{"Image": "test-image", "Config": {"Image": "test-ref"},
                                    "NetworkSettings": {"Networks": {"test-network": {}}}}])
            if args[:3] == ("docker", "image", "inspect"):
                return '[{"RepoDigests": []}]'
            if args[:3] == ("docker", "network", "inspect"):
                return '[{"Internal": false}]'
            if args[-3:] == ("config", "--format", "json"):
                return "{}"
            return "test-value"

        def run(args, **kwargs):
            if "down" in args:
                if cleanup_timeout:
                    raise subprocess.TimeoutExpired(args, 60)
                return subprocess.CompletedProcess(args, cleanup_code)
            if startup_failure:
                raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0)

        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "result"
            stdout = io.StringIO()
            with patch.object(sys, "argv", ["collect_dast.py", "--stage", "after", "--output", str(output)]), \
                    patch.object(dast, "command", side_effect=command), \
                    patch.object(dast, "wait_ready", return_value={"version": "test"}), \
                    patch.object(dast, "api", return_value={}), \
                    patch.object(dast.Scan, "run", return_value=None), \
                    patch.object(dast.subprocess, "run", side_effect=run), \
                    contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
                status = dast.main()
            info = json.loads((output / "run-info.json").read_text())
            return status, info, stdout.getvalue()

    def test_success_is_reported_after_successful_cleanup(self):
        status, info, stdout = self.lifecycle()
        self.assertEqual(status, 0)
        self.assertTrue(info["completed"])
        self.assertEqual(info["cleanup_exit_code"], 0)
        self.assertIn("S12 DAST completed", stdout)

    def test_failed_cleanup_cannot_report_success(self):
        status, info, stdout = self.lifecycle(cleanup_code=1)
        self.assertEqual(status, 1)
        self.assertFalse(info["completed"])
        self.assertEqual(info["cleanup_exit_code"], 1)
        self.assertNotIn("S12 DAST completed", stdout)

    def test_cleanup_timeout_still_saves_incomplete_metadata(self):
        status, info, stdout = self.lifecycle(cleanup_timeout=True)
        self.assertEqual(status, 1)
        self.assertFalse(info["completed"])
        self.assertIn("cleanup_error", info)
        self.assertNotIn("S12 DAST completed", stdout)

    def test_startup_error_is_preserved_and_cleanup_runs(self):
        status, info, stdout = self.lifecycle(startup_failure=True)
        self.assertEqual(status, 1)
        self.assertFalse(info["completed"])
        self.assertEqual(info["cleanup_exit_code"], 0)
        self.assertIn("error", info)
        self.assertNotIn("S12 DAST completed", stdout)


if __name__ == "__main__":
    unittest.main()
