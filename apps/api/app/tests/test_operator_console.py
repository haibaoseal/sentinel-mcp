"""Public console assets cannot replace caller authorization or tenant scoping."""

from app.tests.identities import bearer


def test_console_has_no_credentials_and_is_self_contained(client):
    for name in ("", "/style.css", "/app.js"):
        reply = client.get("/console" + name)
        assert reply.status_code == 200
        assert "no-store" in reply.headers["cache-control"]
        assert "frame-ancestors 'none'" in reply.headers["content-security-policy"]
        for keyword in ("innerHTML", "localStorage", "sessionStorage", "http://", "https://"):
            assert keyword not in reply.text
    assert client.get("/console/secrets.json").status_code == 404
    assert client.get("/v1/approvals?q=refund").status_code == 401
    assert client.get("/v1/tasks?q=refund").status_code == 401


def test_dashboard_matches_only_local_tasks_and_literal_text(client):
    for subject, name in [("omar", "Bill%_Test"), ("omar", "BillXTest"), ("carol", "Bill%_Other")]:
        response = client.post(
            "/v1/tasks",
            headers=bearer(subject),
            json={"request": "订单 ORD-1001 申请退款", "title": name},
        )
        assert response.status_code == 201

    def fetch(resource, **params):
        response = client.get("/v1/" + resource, headers=bearer("bob"), params=params)
        assert response.status_code == 200
        return response.json()

    for resource in ("approvals", "tasks"):
        assert fetch(resource, q="other")["total"] == 0
        assert fetch(resource, q="%_")["total"] == 1
        first, second = (fetch(resource, q="bill", limit=1, offset=i) for i in range(2))
        assert first["total"] == second["total"] == 2
        assert first["items"][0]["id"] != second["items"][0]["id"]
    approval = fetch("approvals", q="%_")["items"][0]
    assert approval["task_title"] == "Bill%_Test" and approval["tool_name"]
    assert fetch("approvals", q=approval["tool_name"], risk=approval["risk_level"])["total"] == 2
    assert fetch("approvals", q=approval["task_id"])["total"] == 1
    assert fetch("approvals", risk="unknown")["total"] == 0
    decision = "/v1/approvals/" + approval["id"] + "/reject"
    assert client.post(decision, headers=bearer("bob"), json={}).status_code == 403
    assert client.post(decision, headers=bearer("carol"), json={}).status_code == 404
    assert client.post(decision, headers=bearer("rita"), json={}).status_code == 200
    assert fetch("approvals")["total"] == 1
    assert fetch("approvals", status="rejected")["total"] == 1
