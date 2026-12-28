"""Throwaway authenticators shared by the test server and its callers in this process."""

import secrets

API_KEYS = [
    dict(key=secrets.token_urlsafe(24), tenant=tenant, role=role, subject=subject)
    for tenant, role, subject in (
        ("tenant-a", "admin", "alice"),
        ("tenant-a", "operator", "omar"),
        ("tenant-a", "approver", "rita"),
        ("tenant-a", "viewer", "bob"),
        ("tenant-b", "admin", "carol"),
    )
]


def bearer(subject: str) -> dict[str, str]:
    identity = next(item for item in API_KEYS if item["subject"] == subject)
    return {"Authorization": "Bearer " + identity["key"]}
