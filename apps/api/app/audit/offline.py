"""Verify a downloaded sentinel-audit/1 stream without the API, a database or .env."""

from __future__ import annotations

import argparse
import hmac
import json
import math
import os
import re
from pathlib import Path
from typing import Any, BinaryIO

from app.audit.envelope import GENESIS_HASH, compute_event_hash, event_hash_payload

MAX_LINE = 8 * 1024 * 1024
HASH = re.compile("[a-f0-9]{64}")
REQUIRED = {"type", "format", "task_id", "chain_verified", "checked", "head"}
EVENT = {
    "id",
    "task_id",
    "seq",
    "event_type",
    "actor_type",
    "actor_id",
    "payload",
    "prev_hash",
    "event_hash",
    "created_at",
}


class InvalidExport(ValueError):
    """Contains a reason and line number only. Never include input content."""

    def __init__(self, reason: str, line: int):
        super().__init__(reason)
        self.line = line


def _unique(pairs):
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError("duplicate key")
    return d


def _finite(s):
    n = float(s)
    if not math.isfinite(n):
        raise ValueError("non-finite")
    return n


def _rows(stream: BinaryIO):
    line = 0
    while True:
        raw = stream.readline(MAX_LINE + 1)
        if not raw:
            return
        line += 1
        if len(raw) > MAX_LINE:
            raise InvalidExport("row_too_large", line)
        try:
            data = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_unique,
                parse_float=_finite,
                parse_constant=_finite,
            )
            if not isinstance(data, dict):
                raise ValueError("object required")
        except (ValueError, OverflowError, RecursionError):
            raise InvalidExport("invalid_json", line) from None
        yield line, data


def _text(s: Any) -> bool:
    return isinstance(s, str) and bool(s.strip())


def _hash(s: Any) -> bool:
    return isinstance(s, str) and HASH.fullmatch(s) is not None


def verify_export(
    stream: BinaryIO,
    *,
    expected_task: str | None = None,
    expected_head: str | None = None,
    key: bytes | None = None,
) -> dict:
    """Bounded per-line parsing. Timestamps are metadata outside the v1 envelope."""
    if key == b"":
        raise InvalidExport("empty_key", 0)
    if expected_head is not None and not _hash(expected_head):
        raise InvalidExport("invalid_expected_head", 0)
    rows = _rows(stream)
    _, m = next(rows, (0, {}))
    if not (
        REQUIRED <= m.keys() <= REQUIRED | {"exported_at"}
        and m["type"] == "manifest"
        and m["format"] == "sentinel-audit/1"
        and _text(m["task_id"])
        and type(m["checked"]) is int
        and m["checked"] > 0
        and _hash(m["head"])
    ):
        raise InvalidExport("invalid_or_empty_manifest", 1)
    if m["chain_verified"] is not True:
        raise InvalidExport("unverified_export", 1)
    if expected_task is not None and m["task_id"] != expected_task:
        raise InvalidExport("wrong_task", 1)
    prev = GENESIS_HASH
    count = 0
    for i, e in rows:
        if (
            e.keys() != EVENT
            or not all(_text(e[k]) for k in ("id", "actor_type", "event_type"))
            or (e["actor_id"] is not None and not isinstance(e["actor_id"], str))
            or not isinstance(e["payload"], dict)
            or not _hash(e["event_hash"])
            or (e["created_at"] is not None and not _text(e["created_at"]))
        ):
            raise InvalidExport("invalid_event", i)
        if e["task_id"] != m["task_id"] or type(e["seq"]) is not int or e["seq"] != count + 1:
            raise InvalidExport("wrong_task_or_sequence", i)
        if e["prev_hash"] != prev:
            raise InvalidExport("predecessor_mismatch", i)
        envelope = event_hash_payload(
            event_id=e["id"],
            task_id=e["task_id"],
            seq=e["seq"],
            event_type=e["event_type"],
            actor_type=e["actor_type"],
            actor_id=e["actor_id"],
            payload=e["payload"],
        )
        try:
            expected = compute_event_hash(prev, envelope, key=key)
        except (ValueError, RecursionError, OverflowError):
            raise InvalidExport("invalid_encoding", i) from None
        if not hmac.compare_digest(e["event_hash"], expected):
            raise InvalidExport("hash_mismatch", i)
        count += 1
        prev = expected
    if count != m["checked"] or not hmac.compare_digest(prev, m["head"]):
        raise InvalidExport("manifest_mismatch", 1)
    if expected_head is not None and not hmac.compare_digest(expected_head, prev):
        raise InvalidExport("anchor_mismatch", 1)
    return dict(
        ok=True,
        checked=count,
        head=prev,
        anchored=expected_head is not None,
        task_bound=expected_task is not None,
        mode="hmac" if key is not None else "unkeyed",
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("file", type=Path)
    p.add_argument("--task", help="Expected task ID from the case record")
    p.add_argument("--head", help="Trusted head recorded separately at export time")
    p.add_argument(
        "--hmac", action="store_true", help="Require AUDIT_HMAC_KEY in the process environment"
    )
    a = p.parse_args(argv)
    key = os.environ.get("AUDIT_HMAC_KEY", "").encode() if a.hmac else None
    try:
        with a.file.open("rb") as stream:
            report = verify_export(stream, expected_task=a.task, expected_head=a.head, key=key)
    except InvalidExport as exc:
        print(json.dumps(dict(ok=False, error=str(exc), line=exc.line)))
        return 2 if exc.line == 0 else 1
    except OSError:
        print(json.dumps(dict(ok=False, error="unreadable_file")))
        return 2
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
