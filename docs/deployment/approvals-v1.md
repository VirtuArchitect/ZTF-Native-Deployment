# Frozen deployment plan approvals v1

Current application release marker: `v1.8.4`. New approval-record contract: `1.0`
(Unreleased). This is B04 for the [B03 deployment intent and graph](intent-v1.md).

The server can record an independent approval of a frozen plan, bind it to one
run, and consume each step authorization once. It rejects changed intent,
graph or step inputs, expired approval, revoked/rejected/pending approval,
self-approval, wrong roles, wrong run/administrator and replay.

**This path records authorization only.** Every response, graph and step receipt
retains execution disabled. It does not call the job manager, a subprocess,
Foundation, Prism, credential resolution, or an execution adapter. The separate
[B05 typed dispatch](dispatch-v1.md) and [B06 controller state](controller-v1.md)
now consume this ledger internally; no live runtime provider is installed and
B07 now coordinates target ownership for B06 runs; live runtime binding remains
required. This approval API does not make existing
approval-mandatory pipelines executable.

## Security and API impact

This adds authenticated `/api/deployment-approvals` endpoints and a separate
versioned ledger. Existing `/api/approvals`, workflow/job endpoints, Foundation
mutation flags, administrator checks, destructive phrases and credential-rotation
single-use approval rules are unchanged. A B04 ID is not a valid approval ID for
those existing execution endpoints. Do not substitute it for their approval or
configuration validation.

| Operation | Role and ownership | Body / result |
|---|---|---|
| `POST /api/deployment-approvals` | Administrator or operator | Exactly `intent` and `graph`; returns pending record, HTTP 201. |
| `GET /api/deployment-approvals/{id}` | Administrator, or the requesting operator | Returns full frozen record for review; other operators/viewers denied. |
| `POST /api/deployment-approvals/{id}/approve` | A different administrator | Empty JSON object; approve only a valid pending request. |
| `POST /api/deployment-approvals/{id}/reject` | A different administrator | Empty JSON object; reject a pending request. |
| `POST /api/deployment-approvals/{id}/revoke` | Administrator | Empty JSON object; revoke pending or approved authority, including future step claims. |
| `POST /api/deployment-approvals/{id}/launch-claim` | Administrator | Exactly `intent`, `graph`, `destructiveConfirmation`; claim one server-generated run ID. |
| `POST /api/deployment-approvals/{id}/step-claim` | The administrator who claimed the run | Exactly `intent`, `graph`, `runId`, `stepId`, `stepInputSha256`; consume one step receipt. |

All POSTs require JSON content type. Duplicate JSON keys, unknown fields and
client-supplied actor/status/expiry are rejected. The application body limit
applies, and the new decoder also bounds content to one MiB. Roles and names
come from the authenticated server session. No client `requestedBy`, `role`,
`decidedBy`, `expiresAt`, `executionEnabled` or completion flag is accepted.

The launch confirmation must be exactly `DEPLOY FOUNDATION VM`. This retains
explicit destructive intent for the frozen Foundation profile; it does not
authorize current Foundation mutation or replace a future adapter's own checks.
The mutation flag can remain disabled while approvals are reviewed. B05 must
check the effective flag, roles, image/intent validation and all applicable
adapter-specific safeguards immediately before any real operation.

Typical failures: HTTP 400 invalid input, 401 unauthenticated, 403 wrong role /
independent approval / validity / revocation, 404 absent record or action,
409 changed scope / replay / wrong order / capacity, 413 body limit and
503 unavailable/corrupt storage. Repeated actions are denied rather than silently
returning a new successful claim. A denied claim does not spend a valid receipt.

## Frozen binding and trusted inputs

The server validates `graph` against `intent` by regenerating the B03 graph.
It stores a detached snapshot and builds its own binding:

- Plan/profile and contract identity.
- Full intent and graph digests.
- Target-scope and hardware/software/build-context digests.
- Every step ID and its intent-bound input digest.

The stored snapshot and fresh supplied bundle are revalidated at decision and
claim time. Equivalent B03 registry/inventory ordering remains equivalent;
changing configuration/image hashes, target inventory, hardware/software
versions, applicability or credential-reference revisions requires a new review.
Rehashing edited graph edges or handler names cannot make the graph valid.

These checks bind the declared reviewed bundle. They do **not** read actual
configuration artifacts, query the vault, attest installed versions or prove
that a caller-supplied digest describes current target state. Before B05 may
admit real execution, a trusted resolver must retrieve/validate the artifact
bytes and immutable credential revisions, recompute their digests and match
them to the frozen envelope. Missing resolution or a mismatch must fail closed.
Do not treat a client resending an old bundle as proof that real inputs remain
unchanged. Hashes and receipt IDs are not signatures or bearer credentials.

The graph stays immutable and planning-only. An approved ledger record refers
to it; neither approval nor consumption edits `execution_enabled` or removes
its blocker list. B06 creates separate execution-state records retaining this
lineage; creating one does not admit live execution.

## Lifetime and state transitions

```text
request -> pending -> approved -> one run claim -> one claim per step
                   -> rejected
pending/approved -> revoked
```

The server sets a fixed 24-hour window from request time. Decision, launch claim
and every step claim check it, including the final claim timestamp inside the
transaction. Missing, malformed, timezone-naive or extended validity timestamps
fail closed. Expiry at the exact boundary is denied. Approval does not extend
the window; a stored `status: approved` is not authority past `expiresAt`.

The requester cannot approve or decide their own request. Only an administrator
can claim a run, and that administrator owns the run's future claims. Each
step digest must be in approved scope and its predecessor authorization must
already be claimed. The predecessor check is **not** proof that its execution
or verifier succeeded: B05 must separately enforce B03's verified-dependency
conditions from trusted execution/evidence state.

There is one run claim per approval and one receipt per step in that run.
Repeated launch, repeated step, a different run or a different administrator
is rejected. Service reload does not reset consumption. After failures, lost
responses or cancellation, do not reset a spent receipt. B08 requires trusted
evidence of target outcomes; a retry/recovery may require a separately reviewed approval.
A fresh independent approval of the same plan is a deliberate reauthorization,
not replay protection against target-level duplicate creation; B07/B08 provide
that additional protection.

Revocation prevents all subsequent claims, even after some steps were consumed.
It cannot undo a receipt or an in-flight remote operation. No execution exists
on this path yet, and this implementation makes no remote-abort guarantee.

## Ledger persistence and concurrency

The new logical document is `deployment-approvals.json`:

```json
{
  "contractVersion": "1.0",
  "requests": {
    "server-generated-uuid": {
      "contractVersion": "1.0",
      "status": "pending",
      "binding": {},
      "intent": {},
      "graph": {},
      "run": null,
      "stepClaims": {},
      "executionEnabled": false,
      "events": []
    }
  }
}
```

This is a structural illustration, not an importable record. The server fills
all identities, timestamps, bindings, actors and audit events. There is no
ledger-import, deletion or receipt-reset API. Requested, approved/rejected,
revoked, run-claimed and step-claimed events are retained with actor and time.
Denied API actions are also logged without request contents or secret values.

All new-ledger operations use `atomic_update_json`:

- File mode: per-document thread lock plus OS inter-process file lock, strict
  JSON loading, private staged file, data flush/fsync and atomic replacement.
  POSIX also syncs the parent directory. Lock acquisition has a bounded wait.
- PostgreSQL: transaction, insert-if-absent, `SELECT ... FOR UPDATE`, guarded
  update and commit. Lock and statement waits are bounded. No new table or
  migration is required; this uses the existing `ztf_documents` table.

Exactly one concurrent caller can consume a given run or step claim. A callback
failure leaves the record unchanged. Unreadable/malformed/duplicate-key file
state, invalid record version and backend failures deny authorization; the
service never recreates a corrupt ledger as empty. Existing legacy storage
read/write behavior is unchanged; only writers using the new transaction method
get its atomicity. Do not write this ledger using legacy `write_json`.

Requests are capped at 1,000 and new creation fails at capacity. Records are
not automatically pruned, because that would discard audit/replay history.
Retention, normalized controller storage and restore reconciliation are B06
work. Protect the ledger with the same access controls as application state.
It contains private inventory and secret-reference names, not resolved values.

The file concurrency contract assumes a local filesystem with working OS locks
and atomic replacement. Network filesystem semantics, Windows host-power-loss
durability, rollback of backups, PostgreSQL deployment durability and failover
must be qualified before live rollout. Restoring an old ledger can restore old
authorization state; do not resume execution after restore without B06/B08
reconciliation and fresh authorization where required.

## Verification and next gates

Focused tests cover exact plan/step binding, material input changes, graph
tampering, roles, self-approval, pending/rejected/revoked/expired records,
malformed expiry, confirmation, wrong run/step/digest, replay, concurrent threads
and processes, reload persistence, storage rollback/corruption, API smoke and
unchanged legacy approval guards. PostgreSQL SQL/transaction behavior is tested
with a test double; live concurrency coverage is opt-in through
`ZTF_TEST_DATABASE_URL` and is skipped when not configured.

```bash
python -m pytest tests/test_deployment_approvals.py tests/test_storage_backend.py -q
```

No test result here establishes vendor compatibility, live Foundation/Prism
execution, real credential rotation or operational acceptance. The internal
B05/B06/B07/B08 components still require live runtime binding, trusted recovery
observers and independent verifiers before enabling unattended execution.
