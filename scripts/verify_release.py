#!/usr/bin/env python3
"""Collect EK3 evidence on a committed version; requires Go, Docker, Syft, Trivy and Gitleaks.

Run from the repository root. Outputs are never overwritten. Only disposable
test databases and the fixed local DAST target are used; no external app target.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEMGREP = "semgrep/semgrep@sha256:b94b53d02fd4a022f9eac4e2af1380f5c3c4c21400e79d3336bdff1d1db5e796"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def save(path: Path, data: object) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("artifacts/s13/candidate"))
    parser.add_argument("--trivy-cache", type=Path, default=Path("artifacts/trivy-cache"))
    args = parser.parse_args()
    if git("status", "--porcelain"):
        parser.error("Commit changes before collecting candidate evidence")
    if git("rev-parse", "--is-shallow-repository") != "false":
        parser.error("A complete Git history is required for secret scanning")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    cache = args.trivy_cache.resolve()
    info = {"checked_commit": git("rev-parse", "HEAD"), "source_tree": git("rev-parse", "HEAD^{tree}"),
            "started_at": now(), "completed": False, "commands": [],
            "scope": "local synthetic-data candidate; Swagger disabled; no public TLS deployment"}

    def run(name: str, *argv: str, env: dict | None = None, timeout: int = 900,
            json_stdout: bool = False, required: bool = True) -> int:
        print(name, flush=True)
        row = {"name": name, "argv": list(argv), "started_at": now()}
        info["commands"].append(row)
        stdout_path = output / (name + (".json" if json_stdout else ".log"))
        with stdout_path.open("w") as stdout, (output / (name + ".stderr.log")).open("w") as stderr:
            result = subprocess.run(argv, cwd=ROOT, env=env, stdout=stdout, stderr=stderr,
                                    timeout=timeout, check=False)
        row.update(exit_code=result.returncode, finished_at=now())
        if required and result.returncode:
            raise RuntimeError(f"{name} failed ({result.returncode}); see saved logs")
        return result.returncode

    compose = ["docker", "compose", "-p", "eventflow-s13-tests", "-f", "docker-compose.test.yml"]
    smoke_compose = ["docker", "compose", "-p", "eventflow-s13-smoke", "-f", "docker-compose.yml"]
    smoke_env = dict(os.environ, APP_PORT="18083", DB_PORT="15435")
    smoke_started = False
    try:
        source_files = [{"path": p, "sha256": sha256(ROOT / p)} for p in git("ls-files").splitlines()
                        if not p.endswith(".md") and not p.startswith("security/evidence/")]
        save(output / "candidate-files.json", source_files)
        for name, argv in [
            ("go-version", ["go", "version"]), ("syft-version", ["syft", "version"]),
            ("trivy-version", ["trivy", "--version"]), ("gitleaks-version", ["gitleaks", "version"]),
            ("docker-version", ["docker", "version", "--format", "{{.Server.Version}}"]),
            ("compose-version", ["docker", "compose", "version", "--short"]),
        ]:
            run(name, *argv)
        if "go1.27.5" not in (output / "go-version.log").read_text():
            raise RuntimeError("Use Go 1.27.5, matching the pinned image and CI")
        for name, version in [("syft", "1.57.1"), ("trivy", "0.76.2"), ("gitleaks", "8.30.1")]:
            if version not in (output / (name + "-version.log")).read_text():
                raise RuntimeError(f"Use {name} {version}")
        run("workflow-pins", sys.executable, "scripts/check_workflow_pins.py")
        run("python-tests", sys.executable, "-m", "unittest", "discover", "-s", "scripts", "-p", "test_*.py", "-v")
        run("postgres-up", *compose, "up", "-d", "--wait")
        run("postgres-version", *compose, "exec", "-T", "test-db", "psql", "-U", "eventflow_test",
            "-d", "eventflow_test", "-Atc", "SELECT version()")
        run("build", "go", "build", "-o", "build/server", "./cmd/server")
        run("vet", "go", "vet", "./...")
        env = dict(os.environ, TEST_DATABASE_URL="postgres://eventflow_test:eventflow_test@127.0.0.1:15432/eventflow_test?sslmode=disable")
        run("tests", "go", "test", "-race", "-count=1", "-timeout=5m", "-v", "./...", env=env)
        test_log = (output / "tests.log").read_text()
        if "--- SKIP:" in test_log or "--- FAIL:" in test_log or "DATA RACE" in test_log:
            raise RuntimeError("Candidate tests must not contain skipped or failed checks")
        run("semgrep", "docker", "run", "--rm", "--network", "none",
            "-e", "SEMGREP_ENABLE_VERSION_CHECK=0", "-e", "SEMGREP_SEND_METRICS=off",
            "-v", f"{ROOT}:/src:ro", "-w", "/src", SEMGREP, "semgrep", "scan",
            "--config", "security/semgrep/s09-rules.yml", "--config", "security/semgrep/s13-rules.yml",
            "--exclude", "artifacts", "--exclude", "security/evidence", "--exclude", "security/semgrep",
            "--exclude", "build", "--json", "--metrics", "off", "--disable-version-check", "--jobs", "2",
            json_stdout=True)
        run("gitleaks-history", "gitleaks", "git", ".", "--log-opts", info["checked_commit"], "--redact",
            "--report-format", "json", "--report-path", str(output / "gitleaks-history.json"))
        # Scan the exact committed tree, rather than ignored build products,
        # caches or outputs from previous verification runs.
        with tempfile.TemporaryDirectory(prefix="eventflow-ek3-tree-") as temporary:
            with tempfile.TemporaryFile() as archive:
                subprocess.run(["git", "archive", info["checked_commit"]], cwd=ROOT, stdout=archive, check=True)
                archive.seek(0)
                with tarfile.open(fileobj=archive) as source:
                    source.extractall(temporary, filter="data")
            try:
                run("gitleaks-tree", "gitleaks", "dir", temporary, "--redact", "--report-format", "json",
                    "--report-path", str(output / "gitleaks-tree.json"))
            finally:
                info["commands"][-1]["argv"] = [a.replace(temporary, "<candidate-tree>")
                                                for a in info["commands"][-1]["argv"]]
        run("source-sbom", "syft", "dir:.", "--exclude", "./.git/**", "--exclude", "./artifacts/**",
            "--exclude", "./security/evidence/**", "--exclude", "./build/**", "--source-name", "event-flow",
            "--source-version", info["checked_commit"], "-o", "cyclonedx-json", json_stdout=True)
        run("trivy-db", "trivy", "image", "--cache-dir", str(cache), "--download-db-only", "--no-progress")
        db = cache / "db/trivy.db"
        info["trivy_db_sha256"] = sha256(db)
        save(output / "trivy-db-metadata.json", json.loads((cache / "db/metadata.json").read_text()))
        run("sca", "trivy", "fs", "--cache-dir", str(cache), "--skip-db-update", "--scanners", "vuln",
            "--skip-dirs", ".git", "--skip-dirs", "artifacts", "--skip-dirs", "security/evidence",
            "--skip-dirs", "build",
            "--format", "json", "--output", str(output / "sca.json"), ".")
        run("dast", sys.executable, "scripts/collect_dast.py", "--stage", "after", "--expect-fixed",
            "--output", str(output / "dast"))
        dast = json.loads((output / "dast/run-info.json").read_text())
        if not dast["completed"] or dast["swagger_enabled"] is not False or dast["commit"] != info["checked_commit"] or dast["git_status"]:
            raise RuntimeError("DAST did not verify the committed release configuration")
        dast_config = json.loads((output / "dast/compose-config.json").read_text())
        if str(dast_config["services"]["app"]["environment"]["SWAGGER_ENABLED"]).lower() != "false":
            raise RuntimeError("DAST configuration enables Swagger")
        image_id = dast["containers"]["app"]["image_id"]
        info["image_id"] = image_id
        # Repeat startup using the documented application Compose file and the
        # exact image built for DAST, rather than rebuilding another artifact.
        smoke_started = True
        info["smoke_port_overrides"] = {"APP_PORT": "18083", "DB_PORT": "15435"}
        run("release-compose-config", *smoke_compose, "config", "--format", "json", env=smoke_env, json_stdout=True)
        config = json.loads((output / "release-compose-config.json").read_text())
        if str(config["services"]["app"]["environment"]["SWAGGER_ENABLED"]).lower() != "false":
            raise RuntimeError("Documented release configuration enables Swagger")
        for service in ["app", "db"]:
            if any(p.get("host_ip") != "127.0.0.1" for p in config["services"][service]["ports"]):
                raise RuntimeError("Release scope requires loopback-only ports")
        run("release-up", *smoke_compose, "up", "-d", "--no-build", "--wait", env=smoke_env)
        run("release-container", *smoke_compose, "ps", "--format", "json", env=smoke_env)
        app_cid = subprocess.check_output([*smoke_compose, "ps", "-q", "app"], cwd=ROOT, env=smoke_env, text=True).strip()
        actual = subprocess.check_output(["docker", "inspect", "-f", "{{.Image}}", app_cid], text=True).strip()
        if actual != image_id:
            raise RuntimeError("Documented startup used a different image from DAST")
        http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        deadline = time.monotonic() + 30
        while True:
            try:
                with http.open("http://127.0.0.1:18083/health", timeout=3) as response:
                    if response.status == 200:
                        break
            except (OSError, ValueError):
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError("Documented release did not become healthy")
            time.sleep(0.5)
        observations = []
        for path, expected in [("/health", 200), ("/swagger", 404), ("/swagger/", 404), ("/swagger/openapi.yaml", 404)]:
            try:
                response = http.open("http://127.0.0.1:18083" + path, timeout=5)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                body = response.read().decode()
                observations.append({"path": path, "status": response.status, "expected": expected,
                                     "headers": dict(response.headers), "body": body})
                if response.status != expected or response.headers.get("X-Content-Type-Options") != "nosniff":
                    raise RuntimeError("Release smoke check failed: " + path)
                if "unpkg.com" in body or "SwaggerUIBundle" in body:
                    raise RuntimeError("Release smoke check returned Swagger resources")
        save(output / "release-smoke.json", {"image_id": actual, "observations": observations})
        run("image-inspect", "docker", "image", "inspect", image_id, json_stdout=True)
        run("image-sbom", "syft", "docker:" + image_id, "-o", "cyclonedx-json", json_stdout=True)
        run("image-scan", "trivy", "image", "--image-src", "docker", "--cache-dir", str(cache),
            "--skip-db-update", "--scanners", "vuln", "--format", "json", "--output",
            str(output / "image-scan.json"), image_id)
        if sha256(db) != info["trivy_db_sha256"]:
            raise RuntimeError("Trivy database changed between scans")
        run("supply-chain-gate", sys.executable, "scripts/check_supply_chain.py",
            str(output / "sca.json"), str(output / "image-scan.json"))
        if git("rev-parse", "HEAD") != info["checked_commit"] or git("status", "--porcelain"):
            raise RuntimeError("The candidate changed during verification")
        for item in source_files:
            if sha256(ROOT / item["path"]) != item["sha256"]:
                raise RuntimeError("A candidate input changed during verification: " + item["path"])
        info["completed"] = True
    except Exception as error:
        info["error"] = str(error)
        print(str(error), file=sys.stderr)
    finally:
        try:
            if smoke_started:
                code = run("release-down", *smoke_compose, "down", "--volumes", "--remove-orphans", env=smoke_env, required=False, timeout=60)
                if code:
                    info["completed"] = False
            code = run("postgres-down", *compose, "down", "--volumes", "--remove-orphans", required=False, timeout=60)
            info["cleanup_exit_code"] = code
            if code:
                info["completed"] = False
        except Exception as error:
            info.update(completed=False, cleanup_error=str(error))
        info["finished_at"] = now()
        # Preserve portable commands in published metadata.
        for row in info["commands"]:
            row["argv"] = [a.replace(str(ROOT), "<repo>").replace(str(output), "<output>")
                            .replace(str(cache), "<trivy-cache>") for a in row["argv"]]
        info["sha256"] = {p.relative_to(output).as_posix(): sha256(p)
                          for p in sorted(output.rglob("*")) if p.is_file() and p.name != "run-info.json"}
        # Include the nested collector's own provenance record as well.
        if (output / "dast/run-info.json").is_file():
            info["sha256"]["dast/run-info.json"] = sha256(output / "dast/run-info.json")
        save(output / "run-info.json", info)
    return 0 if info["completed"] else 1


if __name__ == "__main__":
    sys.exit(main())
