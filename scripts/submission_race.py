"""Two independent API processes race for one task and restart the reader.

Default: disposable SQLite file. --ci-postgres only targets the CI service.
No live providers, approval decisions or remote tools.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import os
import secrets
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))

from app.api.main import create_app  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.db.session import build_engine, create_schema  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy.engine import make_url  # noqa: E402

PAYLOAD = {"request": "订单 ORD-1001 申请退款"}


def _app(url, tenant, token, sandbox):
    return create_app(
        Settings(
            _env_file=None,
            app_env="development",
            database_url=url,
            auto_create_schema=False,
            agent_provider="replay",
            enable_real_connectors=False,
            github_token="",
            enable_mcp_servers=False,
            max_concurrent_tasks=8,
            sentinel_api_keys_json=json.dumps(
                [dict(key=token, tenant=tenant, role="admin", subject="racer")]
            ),
            log_level="warning",
            knowledge_root=str(ROOT / "knowledge"),
            tool_sandbox_root=sandbox,
        )
    )


def _submit(client, token):
    headers = {"Authorization": f"Bearer {token}", "Idempotency-Key": "refund-one"}
    r = client.post("/v1/tasks", json=PAYLOAD, headers=headers)
    if r.status_code == 409 and r.json()["error"]["code"] == "TASK_IN_PROGRESS":
        return 409, r.headers["Location"].rsplit("/", 1)[1]
    r.raise_for_status()
    return r.status_code, r.json()["id"]


def _worker(params, barrier, output):
    with TestClient(_app(*params)) as client:

        def submit(_):
            barrier.wait(timeout=30)
            return _submit(client, params[2])

        with ThreadPoolExecutor(max_workers=4) as pool:
            output.put(list(pool.map(submit, range(4))))


def exercise(url, sandbox):
    params = (url, "race-" + secrets.token_hex(8), secrets.token_urlsafe(24), sandbox)
    ctx = mp.get_context("spawn")
    barrier, output = ctx.Barrier(8), ctx.Queue()
    children = [ctx.Process(target=_worker, args=(params, barrier, output)) for _ in range(2)]
    try:
        for child in children:
            child.start()
        for child in children:
            child.join(60)
            if child.exitcode != 0:
                raise RuntimeError("Worker timed out or failed")
        replies = output.get(timeout=5) + output.get(timeout=5)
    finally:
        for child in children:
            if child.is_alive():
                child.terminate()
                child.join(5)
        output.close()
    counts = Counter(code for code, _ in replies)
    ids = {task for _, task in replies}
    if len(ids) != 1 or counts[201] != 1 or counts[200] + counts[409] != 7:
        raise RuntimeError(f"Unexpected race outcome: {counts}, {len(ids)} task IDs")
    task_id = ids.pop()
    with TestClient(_app(*params)) as reader:
        if _submit(reader, params[2]) != (200, task_id):
            raise RuntimeError("Replay after restart did not return original task")
        headers = {"Authorization": f"Bearer {params[2]}"}
        for resource in ("tasks", "approvals"):
            r = reader.get(f"/v1/{resource}", headers=headers)
            if r.json()["total"] != 1:
                raise RuntimeError(f"Unexpected {resource} count")
        if not reader.get(f"/v1/audit/verify?task_id={task_id}", headers=headers).json()["ok"]:
            raise RuntimeError("Audit chain invalid")
    print(
        json.dumps(
            dict(
                processes=2,
                requests=8,
                status=dict(counts),
                tasks=1,
                approvals=1,
                restart_replay=True,
                audit_ok=True,
            )
        )
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ci-postgres", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        if args.ci_postgres:
            url = os.environ["DATABASE_URL"]
            info = make_url(url)
            if (
                os.getenv("GITHUB_ACTIONS") != "true"
                or info.get_backend_name() != "postgresql"
                or info.host != "127.0.0.1"
                or info.database != "sentinel"
            ):
                parser.error("Use the disposable GitHub Actions database")
        else:
            url = "sqlite:///" + (Path(tmp) / "race.db").as_posix()
            engine = build_engine(url)
            create_schema(engine)
            engine.dispose()
        exercise(url, str(Path(tmp) / "sandbox"))


if __name__ == "__main__":
    main()
