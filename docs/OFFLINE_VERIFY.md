# Recheck a task export offline

A reviewer can validate the downloaded copy later, even if the gateway is unavailable. The file checker reads one line at a time and uses the same version 1 event envelope as the server.

## Review an export

1. In the authenticated console open a task, check the audit chain, and download NDJSON. Record the task ID and the full 64-character **head from the export response** in your separate case log. The console shows this value for non-empty, verified snapshots. API clients can read `X-Chain-Head` and `X-Chain-Checked` on that response. A later verify request might refer to a newer chain.
2. Transfer the file through your approved channel. On a workstation with this package installed, run the following command with the ID and digest from the case record.

```bash
sentinel-check-export events.ndjson --task "$TASK_ID" --head "$DIGEST"
```

From a source checkout without installation, change into `apps/api` and run `python -S -m app.audit.offline /path/to/events.ndjson --task "$TASK_ID" --head "$DIGEST"`. The verifier uses only the Python standard library. It does not read the server's environment file.

3. For HMAC deployments, run in an authorized environment with `AUDIT_HMAC_KEY` supplied by the operator's existing secret manager and add `--hmac`. It will fail if no key is available. Never pass the key as a command argument. A key mismatch will not retry in unkeyed mode.

## Read the result

| Exit | Meaning | Action |
|---|---|---|
| 0 | The supplied checks passed | Confirm `task_bound`, `anchored` and the expected `mode` before relying on the result. |
| 1 | Invalid manifest, malformed record, broken order, digest mismatch or wrong task | Keep the original, investigate the reported line, and request another snapshot. |
| 2 | Unreadable file, invalid option or missing requested key | Fix the local invocation or obtain authorized access. |

Line 1 is the manifest. The output omits payloads, actors, keys and local file names. Empty chains, duplicate JSON keys, non-finite numbers and lines larger than 8 MiB are rejected. The CLI also refuses to export a task with no events.

### What the checks cover

The v1 envelope includes the event ID, task, sequence, event type, actor and payload. The checker recomputes every link, the event count and the head. Timestamps and export metadata are outside the v1 hash. A successful result cannot authenticate those times. Without an independent expected head the file alone cannot show that it is the intended complete snapshot. The task ID should come from the case record. This command does not determine whether an action was justified or apply retention.

### Try it without production access

```bash
python -m pytest -q apps/api/app/tests/test_export_offline.py
```

These tests use a temporary service and replay provider, run the CLI export path and recheck HTTP downloads in a Python subprocess without site packages. They also exercise invalid snapshots and missing credentials.
