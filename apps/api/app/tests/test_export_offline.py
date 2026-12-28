"""Exercise real exports and strict, privacy-preserving offline acceptance."""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from app.audit import cli, offline
from app.audit.envelope import GENESIS_HASH, compute_event_hash, event_hash_payload
from app.tests.identities import bearer
from app.tests.test_audit_cli import _prepare


def sample(key=None):
    payload = {"私有内容": "NEVER-PRINT", "n": 12}
    e = dict(
        event_id="event",
        task_id="job",
        seq=1,
        event_type="export.test",
        actor_type="system",
        actor_id=None,
        payload=payload,
    )
    head = compute_event_hash(GENESIS_HASH, event_hash_payload(**e), key=key)
    event = dict(**e, id=e["event_id"], created_at=None, prev_hash=GENESIS_HASH, event_hash=head)
    del event["event_id"]
    manifest = dict(
        type="manifest",
        chain_verified=True,
        format="sentinel-audit/1",
        task_id="job",
        head=head,
        checked=1,
    )
    return manifest, event


def ndjson(*items):
    return ("\n".join(json.dumps(x, ensure_ascii=False) for x in items) + "\n").encode()


def check(*items, **kwargs):
    return offline.verify_export(io.BytesIO(ndjson(*items)), **kwargs)


def test_download_verifies_and_cli_runs_without_database(client, tmp_path):
    created = client.post(
        "/v1/tasks",
        headers=bearer("omar"),
        json={"request": "订单 ORD-1001 申请退款", "title": "review"},
    ).json()
    task = created["id"]
    response = client.get("/v1/audit/export", headers=bearer("bob"), params={"task_id": task})
    assert response.status_code == 200 and response.headers["X-Chain-Verified"] == "true"
    head = response.headers["X-Chain-Head"]
    assert offline.verify_export(
        io.BytesIO(response.content), expected_task=task, expected_head=head
    )["anchored"]
    file = tmp_path / "events.ndjson"
    file.write_bytes(response.content)
    env = {"PYTHONPATH": str(Path(__file__).resolve().parents[2]), "PYTHONUTF8": "1"}
    for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATH"):
        if key in os.environ:
            env[key] = os.environ[key]
    before = set(tmp_path.rglob("*"))
    result = subprocess.run(
        [
            sys.executable,
            "-B",
            "-S",
            "-m",
            "app.audit.offline",
            str(file),
            "--task",
            task,
            "--head",
            head,
        ],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        check=True,
    )
    assert json.loads(result.stdout)["checked"] == int(response.headers["X-Chain-Checked"])
    assert set(tmp_path.rglob("*")) == before


def test_cli_roundtrip_and_nonexistent_task(tmp_path, monkeypatch):
    task, _ = _prepare(tmp_path, monkeypatch)
    path = tmp_path / "export"
    assert cli.main(["export", "--task", task, "--out", str(path)]) == 0
    assert offline.main([str(path), "--task", task]) == 0
    assert cli.main(["verify", "--task", "absent"]) == 1
    assert cli.main(["export", "--task", "absent", "--out", str(tmp_path / "missing")]) == 1
    assert not (tmp_path / "missing").exists()


@pytest.mark.parametrize(
    "change",
    [
        {"seq": True},
        {"seq": 2},
        {"task_id": "other"},
        {"actor_id": "new"},
        {"prev_hash": "changed"},
        {"unexpected": 0},
        {"payload": {"n": 2}},
        {"event_hash": "!"},
    ],
)
def test_reject_invalid_event(change):
    m, e = sample()
    e.update(change)
    with pytest.raises(offline.InvalidExport) as err:
        check(m, e)
    assert err.value.line == 2


def test_manifest_anchor_and_truncation():
    m, e = sample()
    assert check(m, e)["anchored"] is False
    for items in [
        (m,),
        (m, e, e),
        ({**m, "checked": True}, e),
        ({**m, "head": "0" * 64}, e),
        ({**m, "chain_verified": False}, e),
    ]:
        with pytest.raises(offline.InvalidExport):
            check(*items)
    with pytest.raises(offline.InvalidExport, match="anchor_mismatch"):
        check(m, e, expected_head="f" * 64)
    with pytest.raises(offline.InvalidExport, match="wrong_task"):
        check(m, e, expected_task="other")


def test_keyed_input_and_redacted_errors(tmp_path, monkeypatch, capsys):
    key = os.urandom(16).hex()
    m, e = sample(key.encode())
    path = tmp_path / "private"
    path.write_bytes(ndjson(m, e))
    assert offline.main([str(path)]) == 1
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    assert offline.main([str(path), "--hmac"]) == 2
    monkeypatch.setenv("AUDIT_HMAC_KEY", key)
    assert offline.main([str(path), "--hmac"]) == 0
    path.write_text('{"item":"NEVER-PRINT"', encoding="utf8")
    assert offline.main([str(path)]) == 1
    log = capsys.readouterr().out
    assert "NEVER-PRINT" not in log and key not in log and str(path) not in log


def test_malformed_bytes_and_nested_duplicates(monkeypatch):
    for s in (b'{"n":{"a":1,"a":2}}', b"\xff", b'{"a":Infinity}', b'{"a":1e999}', b""):
        with pytest.raises(offline.InvalidExport):
            offline.verify_export(io.BytesIO(s))
    monkeypatch.setattr(offline, "MAX_LINE", 20)
    with pytest.raises(offline.InvalidExport, match="row_too_large"):
        check(*sample())
