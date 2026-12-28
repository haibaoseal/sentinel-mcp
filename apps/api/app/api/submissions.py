"""Durable, caller-scoped admission for POST /v1/tasks retries."""

from __future__ import annotations

import hashlib
import json
import re

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import AgentTask
from app.observability.metrics import KEYED_SUBMISSIONS


def _digest(*parts: str | None) -> str:
    encoded = json.dumps(parts, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def reserve(
    session: Session, task: AgentTask, keys: list[str], title: str | None
) -> tuple[AgentTask, bool]:
    """Commit the claim before external work. A stale running slot needs reconciliation.

    Only call on the fresh session of a create request. The unique index, not a
    read-before-write check or an in-process mutex, arbitrates competing inserts.
    """
    if len(keys) != 1 or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", keys[0]):
        raise HTTPException(400, {"code": "INVALID_KEY", "message": "Invalid Idempotency-Key"})
    scope = _digest("POST /v1/tasks", task.tenant_id, task.user_id, keys[0])
    fingerprint = _digest(task.user_request, title)
    task.submission_scope = scope
    task.submission_payload = fingerprint
    lookup = select(AgentTask).where(
        AgentTask.submission_scope == scope,
        AgentTask.tenant_id == task.tenant_id,
        AgentTask.user_id == task.user_id,
    )
    existing = session.scalar(lookup)
    if existing is None:
        # End the read snapshot before competing for SQLite's writer lock.
        session.rollback()
        session.add(task)
        try:
            session.commit()
        except IntegrityError:
            session.rollback()
            existing = session.scalar(lookup)
            if existing is None:
                raise
        else:
            KEYED_SUBMISSIONS.labels(result="created").inc()
            return task, True

    if existing.submission_payload != fingerprint:
        KEYED_SUBMISSIONS.labels(result="conflict").inc()
        raise HTTPException(
            409, {"code": "KEY_CONFLICT", "message": "Key already bound to another request"}
        )
    if existing.status in ("pending", "running"):
        KEYED_SUBMISSIONS.labels(result="running").inc()
        raise HTTPException(
            409,
            {
                "code": "TASK_IN_PROGRESS",
                "message": "Inspect task before retrying",
                "task_id": existing.id,
            },
            headers={"Retry-After": "1", "Location": f"/v1/tasks/{existing.id}"},
        )
    KEYED_SUBMISSIONS.labels(result="replayed").inc()
    return existing, False
