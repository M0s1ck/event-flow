#!/usr/bin/env python3
"""Run passive DAST against an isolated, disposable local Compose project.

Python 3 standard library + Docker Compose. No configurable external target.
Alerts are ZAP API results; HTTP observations are separately labelled.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCAL = "http://127.0.0.1:18082"
ZAP = "http://127.0.0.1:18092"
SCOPE = ROOT / "security/zap/scope.json"
# Ignore proxy environment variables, including for loopback/API calls.
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def command(*args: str) -> str:
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def save(path: Path, data: object) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def has_nosniff(headers: str) -> bool:
    for line in headers.splitlines()[1:]:
        name, separator, value = line.partition(":")
        if separator and name.lower() == "x-content-type-options":
            return value.strip().lower() == "nosniff"
    return False


def api(component: str, kind: str, action: str, **params: object) -> dict:
    data = urllib.parse.urlencode(params).encode()
    # ZAP recognises this API hostname even when Docker maps a different host port.
    request = urllib.request.Request(f"{ZAP}/JSON/{component}/{kind}/{action}/",
                                     data=data, headers={"Host": "zap"})
    with HTTP.open(request, timeout=40) as response:
        result = json.load(response)
    if "code" in result:
        raise RuntimeError(f"ZAP {component}/{action}: {result}")
    return result


def direct(method: str, path: str, body: object = None, token: str = "") -> tuple:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(LOCAL + path, data=data, headers=headers, method=method)
    try:
        response = HTTP.open(request, timeout=20)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read().decode()
        return response.status, dict(response.headers), json.loads(raw) if raw else None


def wait_ready() -> dict:
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            version = api("core", "view", "version")
            if direct("GET", "/health")[0] == 200:
                return version
        except (OSError, ValueError, RuntimeError):
            pass
        time.sleep(2)
    raise RuntimeError("DAST app/ZAP did not become ready in 180 seconds")


class Scan:
    def __init__(self, output: Path, expect_fixed: bool):
        self.output = output
        self.expect_fixed = expect_fixed
        self.secrets: list[str] = []
        self.observations: list[dict] = []
        self.scope = json.loads(SCOPE.read_text())
        self.role = ""

    def redact(self, value: object) -> object:
        if isinstance(value, dict):
            return {k: "<redacted>" if k.lower() in {"token", "password", "authorization"}
                    else self.redact(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact(v) for v in value]
        if isinstance(value, str):
            for secret in self.secrets:
                value = value.replace(secret, "<redacted>")
        return value

    def request(self, method: str, path: str, expected: int, token: str = "",
                body: object = None) -> object:
        url = self.scope["target"] + path
        if not re.fullmatch(self.scope["include_regex"], url):
            raise RuntimeError("Request outside fixed DAST scope: " + url)
        payload = json.dumps(body) if body is not None else ""
        headers = [f"{method} {url} HTTP/1.1", "Host: app:8080", "Content-Type: application/json"]
        if token:
            headers.append("Authorization: Bearer " + token)
        headers.append(f"Content-Length: {len(payload.encode())}")
        result = api("core", "action", "sendRequest",
                     request="\r\n".join(headers) + "\r\n\r\n" + payload,
                     followRedirects="false")
        messages = result.get("sendRequest")
        if not isinstance(messages, list) or not messages:
            raise RuntimeError("Unexpected ZAP sendRequest response keys: " + str(list(result)))
        message = messages[0]
        response_headers = message["responseHeader"]
        status = int(response_headers.splitlines()[0].split()[1])
        raw = message["responseBody"]
        try:
            value = json.loads(raw) if raw else None
        except ValueError:
            value = raw
        if isinstance(value, dict) and value.get("token"):
            self.secrets.append(value["token"])
        row = {"role": self.role, "method": method, "url": url, "expected": expected,
               "status": status, "zap_message_id": message["id"],
               "response_headers": response_headers, "response_body": self.redact(value)}
        self.observations.append(row)
        if status != expected:
            raise RuntimeError(f"{self.role}: {method} {path}: HTTP {status}, expected {expected}")
        if self.expect_fixed and not has_nosniff(response_headers):
            raise RuntimeError(f"Missing nosniff: {method} {path}")
        return value

    def start_role(self, role: str) -> None:
        self.role = role
        api("core", "action", "newSession", overwrite="true")
        # ZAP forbids sendRequest in safe mode; protected mode permits only in-scope requests.
        api("core", "action", "setMode", mode="protect")
        api("context", "action", "newContext", contextName="s12")
        api("context", "action", "includeInContext", contextName="s12",
            regex=self.scope["include_regex"])
        api("context", "action", "setContextInScope", contextName="s12", booleanInScope="true")
        api("ascan", "action", "disableAllScanners")
        api("pscan", "action", "setScanOnlyInScope", onlyInScope="true")

    def finish_role(self) -> None:
        # Two empty observations avoid racing the asynchronous passive queue.
        deadline = time.monotonic() + 120
        empty = 0
        while time.monotonic() < deadline:
            remaining = int(api("pscan", "view", "recordsToScan")["recordsToScan"])
            empty = empty + 1 if remaining == 0 else 0
            if empty >= 2:
                break
            time.sleep(1)
        else:
            raise RuntimeError("ZAP passive queue did not drain")
        alerts = api("core", "view", "alerts", baseurl=self.scope["target"], start=0, count=10000)
        save(self.output / f"{self.role}.json", self.redact(alerts))
        rows = [r for r in self.observations if r["role"] == self.role]
        print(f"{self.role}: {len(rows)} requests, {len(alerts['alerts'])} ZAP alerts", flush=True)

    def run(self) -> None:
        self.start_role("anon")
        password = uuid.uuid4().hex
        self.secrets.append(password)
        users = {}
        for name, role in [("owner", "organizer"), ("other", "organizer"),
                           ("alice", "participant"), ("bob", "participant")]:
            account = self.request("POST", "/auth/register", 201, body={
                "login": "s12-" + name, "password": password, "role": role,
                "name": "S12 " + name, "contacts": name + "@example.invalid"})
            session = self.request("POST", "/auth/login", 200,
                                   body={"login": "s12-" + name, "password": password})
            users[name] = {"id": account["id"], "token": session["token"]}
        owner, other, alice, bob = [users[n]["token"] for n in ["owner", "other", "alice", "bob"]]
        # Fixture setup uses direct local HTTP, outside the reported ZAP passes.
        event_body = {"title": "S12 isolated training event", "description": "Synthetic data only",
                      "starts_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
                      "capacity": 3}
        status, _, event = direct("POST", "/events", event_body, owner)
        if status != 201:
            raise RuntimeError("Could not seed training event")
        event_id = event["id"]
        regs = []
        for token in [alice, bob]:
            status, _, registration = direct("POST", f"/events/{event_id}/registrations", token=token)
            if status != 201:
                raise RuntimeError("Could not seed training registration")
            regs.append(registration["id"])
        alice_reg, bob_reg = regs

        for path in ["/health", "/events", f"/events/{event_id}"]:
            self.request("GET", path, 200)
        for path in ["/swagger/", "/swagger/openapi.yaml"]:
            value = self.request("GET", path, 404)
            if "unpkg.com" in str(value) or "SwaggerUIBundle" in str(value):
                raise RuntimeError("Disabled Swagger returned CDN content")
        for method, path, body in [
            ("GET", "/me", None), ("PATCH", "/me", {"name": "Denied"}),
            ("GET", "/registrations/my", None), ("GET", f"/events/{event_id}/participants", None),
            ("POST", "/events", event_body), ("POST", f"/events/{event_id}/registrations", None),
            ("DELETE", f"/registrations/{alice_reg}", None), ("POST", "/auth/logout", None),
        ]:
            self.request(method, path, 401, body=body)
        self.finish_role()

        self.start_role("organizer")
        self.request("GET", "/me", 200, owner)
        participants = self.request("GET", f"/events/{event_id}/participants", 200, owner)
        if len(participants) != 2 or {p["contacts"] for p in participants} != {"alice@example.invalid", "bob@example.invalid"}:
            raise RuntimeError("Owner did not receive exactly the seeded participants")
        created = self.request("POST", "/events", 201, owner, event_body)
        self.request("POST", f"/events/{event_id}/registrations", 403, owner)
        self.request("DELETE", f"/registrations/{alice_reg}", 404, owner)
        self.finish_role()

        self.start_role("other-organizer")
        self.request("GET", "/me", 200, other)
        denied = self.request("GET", f"/events/{event_id}/participants", 404, other)
        if "@example.invalid" in json.dumps(denied):
            raise RuntimeError("Foreign organizer received participant contacts")
        self.finish_role()

        self.start_role("participant")
        self.request("GET", "/me", 200, alice)
        mine = self.request("GET", "/registrations/my", 200, alice)
        if [r["id"] for r in mine] != [alice_reg]:
            raise RuntimeError("Personal registrations are not isolated")
        self.request("GET", f"/events/{event_id}/participants", 403, alice)
        self.request("POST", "/events", 403, alice, event_body)
        self.request("PATCH", "/me", 400, alice, {"name": "Denied", "role": "organizer"})
        me = self.request("GET", "/me", 200, alice)
        if me["role"] != "participant" or me["name"] != "S12 alice":
            raise RuntimeError("Rejected role update changed the profile")
        self.request("PATCH", "/me", 200, alice, {"name": "S12 Alice updated"})
        self.request("DELETE", f"/registrations/{bob_reg}", 404, alice)
        new_reg = self.request("POST", f"/events/{created['id']}/registrations", 201, alice,
                               {"person_id": users["bob"]["id"]})
        mine = self.request("GET", "/registrations/my", 200, alice)
        if {r["id"] for r in mine} != {alice_reg, new_reg["id"]}:
            raise RuntimeError("Registration did not use session identity")
        self.request("DELETE", f"/registrations/{new_reg['id']}", 204, alice)
        self.request("DELETE", f"/registrations/{new_reg['id']}", 404, alice)
        self.request("POST", "/auth/logout", 204, alice)
        self.request("GET", "/me", 401, alice)
        self.finish_role()

        # Independent direct HTTP confirmation of headers and object authorization.
        checks = []
        for label, method, path, token, expected in [
            ("health headers", "GET", "/health", "", 200),
            ("anonymous participants", "GET", f"/events/{event_id}/participants", "", 401),
            ("owner participants and unchanged registrations", "GET", f"/events/{event_id}/participants", owner, 200),
            ("foreign organizer participants", "GET", f"/events/{event_id}/participants", other, 404),
            ("public event after refused cancellation", "GET", f"/events/{event_id}", "", 200),
        ]:
            status, headers, body = direct(method, path, token=token)
            checks.append({"check": label, "method": method, "path": path,
                           "status": status, "expected": expected,
                           "headers": headers, "body": self.redact(body)})
            if status != expected:
                raise RuntimeError("Direct confirmation failed: " + label)
            if label == "owner participants and unchanged registrations":
                if len(body) != 2 or {p["contacts"] for p in body} != {"alice@example.invalid", "bob@example.invalid"}:
                    raise RuntimeError("Denied cancellation changed participants")
            if label == "public event after refused cancellation" and body["free_seats"] != 1:
                raise RuntimeError("Denied cancellation changed free seats")
        save(self.output / "manual-checks.json", checks)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", required=True, choices=["before", "after"])
    parser.add_argument("--expect-fixed", action="store_true", help="Require nosniff on every ZAP response")
    parser.add_argument("--output", type=Path, help="New output directory (default: artifacts/s12/<stage>)")
    args = parser.parse_args()
    output = (args.output or ROOT / "artifacts/s12" / args.stage).resolve()
    output.mkdir(parents=True, exist_ok=False)
    compose = ["docker", "compose", "-p", "eventflow-s12-" + args.stage,
               "-f", str(ROOT / "docker-compose.dast.yml")]
    scan = Scan(output, args.expect_fixed)
    info = {"stage": args.stage, "completed": False, "started_at": datetime.now(timezone.utc).isoformat(),
            "commit": command("git", "rev-parse", "HEAD"),
            "git_status": command("git", "status", "--porcelain"),
            "scope": json.loads(SCOPE.read_text()), "active_scan": False, "swagger_enabled": False,
            "redaction": "Passwords, issued tokens and Authorization values replaced with <redacted>"}
    try:
        with (output / "compose-build.log").open("w") as log:
            subprocess.run([*compose, "up", "-d", "--build"], cwd=ROOT, stdout=log,
                           stderr=subprocess.STDOUT, check=True, timeout=900)
        info["zap_version"] = wait_ready()
        info["zap_addons"] = api("autoupdate", "view", "installedAddons")
        info["passive_scanners"] = api("pscan", "view", "scanners")
        info["docker_version"] = command("docker", "version", "--format", "{{.Server.Version}}")
        info["compose_version"] = command("docker", "compose", "version", "--short")
        info["containers"] = {}
        for service in ["app", "zap", "db"]:
            cid = command(*compose, "ps", "-q", service)
            container = json.loads(command("docker", "inspect", cid))[0]
            image = json.loads(command("docker", "image", "inspect", container["Image"]))[0]
            info["containers"][service] = {"image_id": container["Image"],
                                           "image_ref": container["Config"]["Image"],
                                           "repo_digests": image.get("RepoDigests", []),
                                           "networks": list(container["NetworkSettings"]["Networks"])}
        network = info["containers"]["app"]["networks"][0]
        info["network_internal"] = json.loads(command("docker", "network", "inspect", network))[0]["Internal"]
        save(output / "compose-config.json", json.loads(command(*compose, "config", "--format", "json")))
        scan.run()
        info["completed"] = True
        info["requests"] = len(scan.observations)
    except Exception as error:
        info["error"] = str(scan.redact(str(error)))
    finally:
        save(output / "http-observations.json", scan.observations)
        # Never persist ZAP sessions or container logs containing live credentials.
        info["sha256"] = {p.name: digest(p) for p in sorted(output.iterdir()) if p.is_file()}
        configs = [SCOPE, ROOT / "docker-compose.dast.yml", Path(__file__).resolve()]
        info["config_sha256"] = {str(p.relative_to(ROOT)): digest(p) for p in configs}
        try:
            info["cleanup_exit_code"] = subprocess.run(
                [*compose, "down", "--volumes", "--remove-orphans"],
                cwd=ROOT, stdout=subprocess.DEVNULL, timeout=60,
            ).returncode
        except (OSError, subprocess.TimeoutExpired) as error:
            info["cleanup_exit_code"] = None
            info["cleanup_error"] = str(scan.redact(str(error)))
        if info["cleanup_exit_code"] != 0:
            info["completed"] = False
            info.setdefault("error", "Test stand cleanup failed; see cleanup_exit_code/cleanup_error")
        info["finished_at"] = datetime.now(timezone.utc).isoformat()
        save(output / "run-info.json", info)
    if not info["completed"]:
        print("S12 DAST incomplete: " + info["error"], file=sys.stderr)
        return 1
    print("S12 DAST completed; reports: " + str(output), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
