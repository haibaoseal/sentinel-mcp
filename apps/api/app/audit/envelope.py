"""The existing sentinel-audit/1 event envelope. Shared by online and file verification."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

GENESIS_HASH = "GENESIS"


def canonical_json(payload: dict[str, Any]) -> str:
    """Deterministic serialisation. Sorted keys so field order cannot change a hash."""
    return json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    )


def event_hash_payload(
    *,
    event_id: str,
    task_id: str | None,
    seq: int,
    event_type: str,
    actor_type: str,
    actor_id: str | None,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """The hashed envelope.

    ``seq`` is inside the envelope, so moving an event to a different position
    invalidates its own hash as well as its successor's ``prev_hash``.
    """
    return {
        "event_id": event_id,
        "task_id": task_id,
        "seq": seq,
        "event_type": event_type,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "payload": payload,
    }


def compute_event_hash(
    prev_hash: str, envelope: dict[str, Any], *, key: bytes | None = None
) -> str:
    message = f"{prev_hash}{canonical_json(envelope)}".encode()
    if key is not None:
        return hmac.new(key, message, hashlib.sha256).hexdigest()
    return hashlib.sha256(message).hexdigest()
