"""Contract tests with the configured test identities, never live connectors."""

from __future__ import annotations

import json
import secrets

import pytest
from app.api import service
from app.api.auth import Principal
from app.api.main import create_app
from app.api.submissions import reserve
from app.core.errors import ConfigurationError
from app.db.models import AgentTask
from fastapi.testclient import TestClient
from sqlalchemy import select, text

BODY = {"request": "订单 ORD-1001 申请退款"}


def headers(settings, user="alice", key="order-1"):
    key_row = next(k for k in json.loads(settings.api_keys_json) if k["subject"] == user)
    return {"Authorization": "Bearer " + key_row["key"], "Idempotency-Key": key}


def test_task_replay_conflict_and_principal_isolation(client, api_settings, api_app):
    key = secrets.token_hex(16)
    h = headers(api_settings, key=key)
    first = client.post("/v1/tasks", json=BODY, headers=h)
    assert first.status_code == 201
    assert first.headers["Idempotency-Replayed"] == "false"
    retry = client.post("/v1/tasks", json=BODY, headers=h)
    assert retry.status_code == 200
    assert retry.headers["Idempotency-Replayed"] == "true"
    assert retry.json() == first.json()
    for change in (dict(title="different"), dict(request="different")):
        r = client.post("/v1/tasks", json={**BODY, **change}, headers=h)
        assert r.status_code == 409 and r.json()["error"]["code"] == "KEY_CONFLICT"
    assert client.get("/v1/approvals", headers=h).json()["total"] == 1
    for subject in ("omar", "carol"):
        other = client.post("/v1/tasks", json=BODY, headers=headers(api_settings, subject, key))
        assert other.status_code == 201 and other.json()["id"] != first.json()["id"]
    assert (
        client.post("/v1/tasks", json=BODY, headers=headers(api_settings, "bob", key)).status_code
        == 403
    )
    with api_app.state.session_factory() as db:
        rows = db.scalars(select(AgentTask)).all()
        assert len({t.submission_scope for t in rows}) == 3
        assert all(t.submission_scope != key for t in rows)
    assert key not in retry.text and key not in client.get("/metrics").text


@pytest.mark.parametrize("bad", ["", "a b", "x" * 129, "a,b"])
def test_reject_bad_key(client, api_settings, bad):
    h = headers(api_settings, key=bad)
    assert client.post("/v1/tasks", json=BODY, headers=h).status_code == 400
    assert client.get("/v1/tasks", headers=h).json()["total"] == 0


def test_unkeyed_requests_remain_independent(client, api_settings):
    h = headers(api_settings)
    del h["Idempotency-Key"]
    replies = [client.post("/v1/tasks", json=BODY, headers=h) for _ in range(2)]
    assert all(r.status_code == 201 for r in replies)
    assert replies[0].json()["id"] != replies[1].json()["id"]


def test_replay_observes_post_approval_state_without_another_call(client, api_settings):
    h = headers(api_settings)
    first = client.post("/v1/tasks", json=BODY, headers=h).json()
    assert first["status"] == "waiting_approval"
    target = client.get("/v1/approvals", headers=h).json()["items"][0]["id"]
    decided = client.post(
        f"/v1/approvals/{target}/approve", headers=headers(api_settings, "rita"), json={}
    )
    assert decided.json()["executed"]
    before = client.get("/v1/tasks/" + first["id"], headers=h).json()
    replay = client.post("/v1/tasks", json=BODY, headers=h)
    assert replay.status_code == 200
    assert replay.json() == before
    assert replay.json()["status"] == "completed"
    assert client.get("/v1/approvals", headers=h).json()["total"] == 0


def test_duplicate_key_headers_are_rejected(client, api_settings):
    h = list(headers(api_settings).items()) + [("Idempotency-Key", "ambiguous")]
    assert client.post("/v1/tasks", json=BODY, headers=h).status_code == 400


def test_committed_claim_survives_lost_worker_and_missing_index_is_detected(api_settings, tmp_path):
    settings = api_settings.model_copy(
        update={"database_url": "sqlite:///" + (tmp_path / "restart.db").as_posix()}
    )
    h = headers(settings)
    caller = Principal("tenant-a", "admin", "alice", "test")
    first = create_app(settings)
    with TestClient(first), first.state.session_factory() as db:
        task = service.new_task(first.state.runtime, caller, BODY["request"], None)
        slot, owner = reserve(db, task, ["order-1"], None)
        assert owner
        task_id = slot.id
        # Exit after durable admission, before anything can mark completion.
    restarted = create_app(settings)
    with TestClient(restarted) as client:
        retry = client.post("/v1/tasks", json=BODY, headers=h)
        assert retry.status_code == 409 and retry.json()["error"]["code"] == "TASK_IN_PROGRESS"
        assert retry.headers["Location"] == f"/v1/tasks/{task_id}"
        assert retry.headers["Retry-After"] == "1"
        assert client.get("/v1/approvals", headers=h).json()["total"] == 0
        with restarted.state.engine.begin() as conn:
            conn.execute(text("DROP INDEX ix_agent_tasks_submission_scope"))
    with pytest.raises(ConfigurationError, match="unique index"):
        create_app(settings)


def test_failed_task_is_not_automatically_executed_again(api_settings, api_app, monkeypatch):
    calls = []

    def fail(**kwargs):
        calls.append(kwargs["task_id"])
        raise RuntimeError("injected failure")

    monkeypatch.setattr(api_app.state.runtime.loop, "run_traced", fail)
    h = headers(api_settings)
    with TestClient(api_app, raise_server_exceptions=False) as client:
        assert client.post("/v1/tasks", json=BODY, headers=h).status_code == 500
        replay = client.post("/v1/tasks", json=BODY, headers=h)
        assert replay.status_code == 200 and replay.json()["status"] == "failed"
        assert calls == [replay.json()["id"]]
