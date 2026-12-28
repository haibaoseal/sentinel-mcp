"""Approval endpoints: the human side of a held call."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.api import service
from app.api.auth import Principal, require_role
from app.api.deps import get_runtime, get_session, get_settings
from app.api.schemas import ApprovalDecision, ApprovalList, ApprovalOut, ApprovalResult
from app.approvals.service import ApprovalService
from app.core.config import Settings
from app.db.models import AgentTask, ApprovalRequest, ToolCall
from app.observability import metrics
from app.runtime import Runtime

router = APIRouter(prefix="/v1/approvals", tags=["approvals"])


@router.get("", response_model=ApprovalList, summary="List approvals for this tenant")
def list_approvals(
    status_filter: str | None = Query(default="pending", alias="status"),
    q: str = Query(default="", max_length=128),
    risk: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_role("viewer")),
) -> ApprovalList:
    conditions = [ApprovalRequest.tenant_id == principal.tenant_id]
    if status_filter and status_filter != "all":
        conditions.append(ApprovalRequest.status == status_filter)
    if risk:
        conditions.append(ApprovalRequest.risk_level == risk)
    if q.strip():
        conditions.append(
            or_(
                *[
                    field.icontains(q.strip(), autoescape=True)
                    for field in (
                        ApprovalRequest.id,
                        ApprovalRequest.task_id,
                        AgentTask.title,
                        ToolCall.tool_name,
                    )
                ]
            )
        )
    # Keep orphaned holds visible, but never decorate them with a foreign task.
    base = (
        select(ApprovalRequest, AgentTask.title, ToolCall.tool_name)
        .outerjoin(
            AgentTask,
            and_(
                AgentTask.id == ApprovalRequest.task_id, AgentTask.tenant_id == principal.tenant_id
            ),
        )
        .outerjoin(
            ToolCall,
            and_(ToolCall.id == ApprovalRequest.tool_call_id, ToolCall.task_id == AgentTask.id),
        )
        .where(*conditions)
    )
    total = session.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = session.execute(
        base.order_by(ApprovalRequest.created_at.asc(), ApprovalRequest.id.asc())
        .limit(limit)
        .offset(offset)
    ).all()
    return ApprovalList(
        items=[
            ApprovalOut.model_validate(
                dict(service.approval_summary(row), task_title=title, tool_name=tool)
            )
            for row, title, tool in rows
        ],
        total=int(total),
    )


@router.get("/{approval_id}", response_model=ApprovalOut, summary="Get one approval")
def get_approval(
    approval_id: str,
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_role("viewer")),
) -> ApprovalOut:
    approval = service.get_approval(session, approval_id, principal.tenant_id)
    return ApprovalOut.model_validate(service.approval_summary(approval))


@router.post(
    "/{approval_id}/approve",
    response_model=ApprovalResult,
    summary="Approve a held call, optionally editing its arguments",
)
def approve(
    approval_id: str,
    decision: ApprovalDecision,
    session: Session = Depends(get_session),
    runtime: Runtime = Depends(get_runtime),
    settings: Settings = Depends(get_settings),
    principal: Principal = Depends(require_role("approver")),
) -> ApprovalResult:
    service.get_approval(session, approval_id, principal.tenant_id)
    outcome = ApprovalService(
        firewall=runtime.firewall,
        session=session,
        enforce_separation_of_duties=settings.enforce_separation_of_duties,
    ).approve(
        approval_id,
        reviewer_id=principal.subject,
        modified_arguments=decision.modified_arguments,
        comment=decision.comment,
    )
    approval = service.get_approval(session, approval_id, principal.tenant_id)
    task_id = approval.task_id
    resumed = False
    task_status: str | None = None
    task_answer: str | None = None
    if decision.resume and outcome.executed and outcome.result is not None and task_id is not None:
        task = service.get_task(session, task_id, principal.tenant_id)
        if task.resume_state_json:
            updated_task = service.resume_task_after_approval(
                session=session,
                runtime=runtime,
                task=task,
                approval_id=approval_id,
                approved_result=outcome.result,
            )
            resumed = True
            task_status = updated_task.status
            task_answer = updated_task.answer
    session.commit()
    metric_label = outcome.status
    if outcome.status == "executed":
        metric_label = "modified" if decision.modified_arguments is not None else "approved"
    metrics.APPROVAL_DECISIONS.labels(decision=metric_label).inc()
    return ApprovalResult(
        approval_id=outcome.approval_id,
        status=outcome.status,
        executed=outcome.executed,
        task_id=task_id,
        reason=outcome.reason,
        policy_decision=outcome.policy_decision,
        data=outcome.result.data if outcome.result is not None else None,
        resumed=resumed,
        task_status=task_status,
        task_answer=task_answer,
    )


@router.post(
    "/{approval_id}/reject",
    response_model=ApprovalResult,
    summary="Reject a held call; nothing executes",
)
def reject(
    approval_id: str,
    decision: ApprovalDecision,
    session: Session = Depends(get_session),
    runtime: Runtime = Depends(get_runtime),
    principal: Principal = Depends(require_role("approver")),
) -> ApprovalResult:
    approval = service.get_approval(session, approval_id, principal.tenant_id)
    task_id = approval.task_id
    outcome = ApprovalService(firewall=runtime.firewall, session=session).reject(
        approval_id,
        reviewer_id=principal.subject,
        comment=decision.comment,
    )
    session.commit()
    metrics.APPROVAL_DECISIONS.labels(decision="rejected").inc()
    return ApprovalResult(
        approval_id=outcome.approval_id,
        status=outcome.status,
        executed=False,
        task_id=task_id,
        reason=outcome.reason,
    )
