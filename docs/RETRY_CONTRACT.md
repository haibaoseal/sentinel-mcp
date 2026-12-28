# Retrying task creation after a timeout

Run the service from the repository root, or start the installed package in a deployment directory containing `knowledge/`, `sandbox/` and `evals/`. A wheel resolves relative data paths against the process working directory at import. Editable installs use the checkout root. Use absolute `TOOL_SANDBOX_ROOT` and `KNOWLEDGE_ROOT` for separately mounted data. Built-in policy and guardrail rules are bundled in the wheel. The container runs from `/app` and stores its default SQLite database under `/data`. Test a restart with the original database attached.

[Admission code](../apps/api/app/api/submissions.py) · [HTTP tests](../apps/api/app/tests/test_submission_retries.py) · [Two-process race](../scripts/submission_race.py) · [Governance workload](../reports/pilot_simulation.md)

A client can lose the response after a tool has already run. Attach one `Idempotency-Key` to the original POST and reuse it with the same request and title. The service binds the key to the authenticated tenant, subject and endpoint. Different principals do not share reservations. A key is one to 128 ASCII letters, digits, dots, underscores, colons or hyphens. Generate an opaque identifier per logical request. Do not put credentials or customer information in it.

```http
POST /v1/tasks HTTP/1.1
Content-Type: application/json
Authorization: Bearer <operator-credential>
Idempotency-Key: job-001

{"request":"订单 ORD-9001 申请退款"}
```

| Response | Meaning | Client action |
|---|---|---|
| 201 | New task. The submission is committed before invoking the agent. | Record the task ID and Location. |
| 200 with Idempotency-Replayed true | The task already exists. Returns its **current** state, including a subsequent approval or failure. | Read the result. No second task is created. |
| 409 TASK_IN_PROGRESS | An owner reserved the key and has no committed result yet. | Poll Location, respect Retry-After, and keep the same key. |
| 409 KEY_CONFLICT | Request or title changed for a used key. | Inspect the original request. Never retry a conflicting payload automatically. |
| 400 INVALID_KEY | Invalid or duplicate header. | Correct the client. |
| 429 | Tenant budget or execution slots exhausted. | Back off before retrying with the same key. |

Requests without the header retain independent execution. Authentication, role, rate and concurrency checks still run on retries. `sentinel_keyed_submissions_total` exposes created, replayed, running and conflict counts with bounded labels. The key is stored as a scoped digest. Access to task text and audit data still needs the standard tenant and retention controls.

## Failure boundary

The database unique index selects a single owner across API processes using the same database. A competing insert that loses a race is rolled back and resolves the existing task. The claim survives process exit. If the owner dies after admission, the durable row can remain running indefinitely. Inspect the audit chain, tool-side receipts and pending approvals before reconciling it. There is deliberately no automatic takeover. If a provider completed an external effect before the worker lost its transaction, only downstream idempotency or reconciliation can establish the outcome. A new key, task deletion or restoration of an older backup can defeat deduplication.

This feature covers task creation. Approval serialization is separate. Tool retries, rate limits and circuit breakers retain the scope documented in [operations](OPERATIONS.md). Shared admission does not provide exactly-once remote execution or cluster-wide rate limits.

## Rollout and verification

Back up the target database. Stop old writers. Use the project's pinned API extra and configure DATABASE_URL for the intended database. Run `python -m alembic upgrade head` and `python -m alembic check` before restarting the API. The revision `d2b4863fb102` adds two nullable columns and a unique index. Existing rows stay unkeyed. Schema creation alone cannot upgrade an older table. For rollback, drain writes, reconcile outstanding calls and retain the new schema while testing compatible code. Dropping the columns destroys retry history.

```bash
python -m pytest -q apps/api/app/tests/test_submission_retries.py apps/api/app/tests/test_migrations.py
python scripts/submission_race.py
python scripts/api_smoke.py
python scripts/pilot_simulation.py --tasks 1000 --out-dir out/pilot
```

The race uses a fresh SQLite database, two independent FastAPI processes, four requests per process, and the deterministic replay provider. A third app instance checks the result after both workers exit. In one local run, eight simultaneous requests produced one 201 and seven 409 responses, one task and one pending approval. Retrying after restart returned 200 with the same task ID and a valid audit chain. Depending on timing, other contenders may return 200. The invariant is exactly one new task. This test uses in-process HTTP clients in each worker, without a network proxy. The PostgreSQL CI job runs the same race on its disposable migrated database.

In a separate 1,000-task deterministic simulation, 400 high-risk calls were blocked and 200 held, with no high-risk execution and 1,000 audit chains verified. Those counts measure this workload and policy configuration. They cannot estimate production false-positive rates or model quality.
