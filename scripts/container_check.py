"""Exercise the installed wheel and real entrypoint inside a disposable CI container."""

import json
import os
import secrets
import subprocess
import tempfile
import time
from importlib.resources import files
from pathlib import Path
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener


def main():
    if os.name != "posix" or os.getuid() == 0 or not Path("/.dockerenv").exists():
        raise RuntimeError("Use the non-root CI Docker image")
    if Path("sandbox/commerce.db").exists():
        raise RuntimeError("A local database was copied into the image")
    from app.core.paths import BASELINE_FILE, KNOWLEDGE_DIR, SANDBOX_DIR, SCENARIOS_FILE

    assert SANDBOX_DIR == Path.cwd() / "sandbox" and os.access(SANDBOX_DIR, os.W_OK)
    assert (KNOWLEDGE_DIR / "returns.md").is_file()
    assert BASELINE_FILE.is_file() and SCENARIOS_FILE.is_file()
    for package, filename in (
        ("app.policy", "default_policy.yaml"),
        ("app.security", "guardrail_patterns.yaml"),
    ):
        if not files(package).joinpath(filename).is_file():
            raise RuntimeError(f"Missing packaged resource: {package}/{filename}")
    opener = build_opener(ProxyHandler({}))
    users = [
        dict(key=secrets.token_urlsafe(24), subject=role, role=role, tenant="ci")
        for role in ("operator", "approver")
    ]

    def call(path, body=None, actor=0):
        req = Request("http://127.0.0.1:8000/" + path)
        if path.startswith("v1/"):
            req.add_header("Authorization", "Bearer " + users[actor]["key"])
        if path == "v1/tasks":
            req.add_header("Idempotency-Key", "queue-restart")
        if body is not None:
            req.add_header("Content-Type", "application/json")
            req.data = json.dumps(body).encode()
        with opener.open(req, timeout=5) as response:
            buf = response.read()
            return json.loads(buf) if path.startswith("v1/") else buf

    with tempfile.TemporaryDirectory(dir="/data") as scratch:
        env = dict(
            os.environ,
            DATABASE_URL="sqlite:///" + scratch + "/ci.db",
            SENTINEL_API_KEYS_JSON=json.dumps(users),
            AGENT_PROVIDER="replay",
            ENABLE_MCP_SERVERS="false",
            ENABLE_REAL_CONNECTORS="false",
            AUTO_CREATE_SCHEMA="false",
            PORT="8000",
        )
        body = {"request": "订单 ORD-1001 申请退款"}
        target = None
        for _ in range(2):
            with subprocess.Popen(["/app/scripts/docker-entrypoint.sh"], env=env) as proc:
                try:
                    for _ in range(100):
                        if proc.poll() is not None:
                            raise RuntimeError("entrypoint exited before readiness")
                        try:
                            if call("readyz"):
                                break
                        except URLError:
                            time.sleep(0.2)
                    else:
                        raise TimeoutError("readiness")
                    for asset in ("console", "console/app.js", "console/style.css"):
                        assert call(asset)
                    task = call("v1/tasks", body)
                    queue = call("v1/approvals?q=ORD-1001")
                    if target is None:
                        target = task["id"]
                        assert queue["total"] == 1
                        item = queue["items"][0]
                        assert item["task_id"] == target and item["tool_name"]
                        result = call(
                            "v1/approvals/" + item["id"] + "/reject",
                            {"comment": "declined by CI reviewer"},
                            actor=1,
                        )
                        assert result["status"] == "rejected" and not result["executed"]
                    else:
                        assert task["id"] == target and queue["total"] == 0
                        assert call("v1/tasks?limit=1")["total"] == 1
                        assert call("v1/approvals?status=rejected")["total"] == 1
                    assert call("v1/audit/verify?task_id=" + target)["ok"]
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=10)
    print("Packaged assets, startup migrations, rejection and restart replay passed.")


if __name__ == "__main__":
    main()
