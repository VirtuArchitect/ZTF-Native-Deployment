# Durable deployment controller v1

B06 implementation, Unreleased; application release marker remains v1.8.4.
This controller adopts an existing B04 run for the confirmed classic Foundation
VM / three-node AHV / existing Prism Central profile. Required version inputs,
immutable B03 graphs and all existing approval/pipeline safeguards remain intact.
See [typed dispatch](dispatch-v1.md) and [approval binding](approvals-v1.md).
The [B07 locking extension](locking-v1.md) now acquires durable target ownership
atomically with attempt reservation and fences dispatch/verification/completion.
The [B08 recovery extension](reconciliation-v1.md) advances the journal root to
`1.2`; per-run records and frozen plan contracts remain `1.0`.

## Implemented boundary

`deployment_controller.DeploymentController` persists a separate versioned
`deployment-runs.json` document through the existing storage backend's atomic
transaction primitive. File storage uses process/thread locks and durable replace;
PostgreSQL uses the existing document table and row transaction. There is no new
database table, migration or runtime dependency. Live PostgreSQL acceptance still
requires a configured test database; backend-neutral code is not live evidence.

Each run stores its approval/run/administrator lineage, frozen intent/graph,
ordered per-step state, immutable input digests, attempt IDs/worker IDs/timestamps,
attempt history, B04 receipt IDs, independent verification references and audit
events. Sensitive configuration bytes, passwords, provider errors and logs are
not copied into controller state. Graph flags and blocker lists remain unchanged;
they express the original admission requirements, not an updated backlog status.

Internal `advance` performs **one step**. It does not start a background loop or
automatically resume infrastructure work at application startup:

1. Validate authenticated administrator ownership and the still-approved B04 run.
2. Atomically reserve the next pending step and persist its attempt before effects.
   Predecessors must be durably `verified`. Another worker cannot reserve it.
3. Require trusted providers. Obtain/adopt an exact unspent B04 step reservation;
   persist its ID before calling the B05 dispatcher.
4. For supported mutations, call the typed dispatcher under its runtime lease.
   Recheck controller stop/attempt ownership at the final dispatch gate. The
   existing handler must report success; this alone never verifies the step.
5. Call a separate trusted verifier, require a typed `Verification` bound to run,
   step and input digest with a bounded evidence reference, and recheck B04.
6. Atomically record the verified outcome, or block/record uncertainty. Only
   verified completion makes the next step eligible. All steps, including handoff
   with recorded owner acceptance, must verify before the run is `verified`.

Read-only/control steps `preflight`, `verify_formation`, `acceptance` and `handoff`
use the verifier port. No live verifier is installed. Candidate credential,
identity, lifecycle, workload and protection implementations remain blocked.
Unsupported/excluded controls never become successful no-ops. A deployment cannot
currently reach a real workload-ready state through this controller.
The [B10 credential lifecycle](credentials-v1.md) now adds an internal typed
handler and independent completion evidence. Its live adapters remain uninstalled;
later steps require the verified transition artifact before dispatch.
The [B11 core baseline](core-v1.md) now requires typed setting/health evidence
and fresh B09 formation using those B10 references. Later steps also require
the validated core summary; live observer/runtime providers remain uninstalled.
The [B12 network baseline](network-v1.md) adds typed VLAN/host evidence, fresh
formation and learned network UUIDs. Later steps require validated network evidence;
live network observers and runtime providers remain gated.

## State, failure and restart semantics

| State | Meaning / next action |
|---|---|
| `pending` | Eligible for one explicit advance after approval/dependency checks. |
| `running` | Reserved durable attempt; never silently replay after restart. |
| `verified` | Independent evidence recorded; final run status requires every step. |
| `blocked` | Admission/read-only verification failed before dispatch consumption. Investigate; explicit `retry_blocked` may reset only unspent work. |
| `uncertain` | Dispatch was consumed, an effect may have occurred, storage inspection failed or an attempt was interrupted. B08 can reconcile with trusted evidence; consumed mutation retry remains forbidden. |
| `stopped` | Stop intent persisted and no further step will advance. It does not assert a remote abort or rollback. |
| `retired` | B08 recorded safe retirement and released retained targets. No further execution is allowed on this run. |

`failed` is reserved in the state vocabulary; effects with an unclear outcome
currently become `uncertain` rather than implying no change occurred. Explicit
safe retries retain previous attempts, require current approval and are capped at
20 attempts per step. The store caps runs at 1,000 and does not prune replay history.
Repeated stop requests are idempotent.

Crashes between the controller and approval documents cannot be one transaction.
Persisting the controller reservation first deliberately leaves a running attempt
for reconciliation, including a crash before/after B04 consumption or after a
remote effect but before its outcome is committed. A final write failure does not
reset the attempt. New controller instances can read the state but cannot
automatically advance a `running` run. Internal `mark_interrupted` requires the
exact attempt ID and must be called only after the owning worker is confirmed
dead. It makes the attempt uncertain; a stale completion cannot overwrite it.
B07 also quarantines its target reservations and invalidates the old fence.
This does not prove a remote abort and must not displace an active worker.

Stop during execution records intent and allows the current operation's actual
verification outcome to be recorded; subsequent steps remain pending. Remote
abort semantics, live validation of B07 fencing, reconciliation/resume (B08)
and independent live formation verification (B09) remain required engineering.
The [B09 PE formation implementation](formation-v1.md) now supplies a strict
read-back adapter and durable UUID evidence; its live providers and version-specific
validation remain gated. B08's local recovery implementation is described in
[reconciliation v1](reconciliation-v1.md).

## Metadata API and security impact

These additive routes are authenticated, administrator-only and owner-scoped:

| Route | Exact body / behavior |
|---|---|
| `POST /api/deployment-runs` | `approvalId`, `runId`, `intent`, `graph`; adopt an approved, already claimed B04 run. Repeated identical creation returns the same record. |
| `GET /api/deployment-runs/{runId}` | Read the owner's durable state, including after expiry/revocation so incidents remain inspectable. |
| `POST /api/deployment-runs/{runId}/stop` | Empty JSON object; persist stop intent even after authority expires/revokes. |

Responses declare `executionEnabled: false` for this metadata API. It never
submits jobs, accepts execution/evidence claims or installs runtime providers.
There is no public advance, arbitrary retry or state-patching endpoint. B08 adds
the owner/admin-only `/reconcile` action using a trusted backend evidence provider.
JSON body/type/duplicate-key/unknown-field bounds apply; errors sanitize storage
details. A B04 ID remains invalid at legacy workflow approval endpoints.

There is no live provider wiring, scheduler integration or unattended deployment
claim. The internal controller accepts trusted application ports for future
runtime/job allocation and verification; test doubles prove transitions only.
The legacy job bridge requires an already-running owned job. A future controller
worker must allocate this under runtime/target fencing and keep credentials and
legacy global configuration isolated for the handler lifetime.

## Focused acceptance / UAT boundary

Run `python -m pytest tests/test_deployment_controller.py tests/test_deployment_dispatch.py tests/test_deployment_approvals.py tests/test_storage_backend.py -q`.
The mocked smoke exercises preflight -> typed Foundation dispatch -> independent
verification -> formation verification, then blocks the unsupported credential
step. Negative cases cover replay, concurrent advances, stale workers, stop,
revocation/expiry, state write failure, corrupt storage and restart uncertainty.
The authenticated API smoke creates, reads and stops state without job submission.

Before live UAT: install verified runtime/credential/image pinning, fenced target
ownership and isolated legacy configuration; implement independent verifiers and
remaining adapters; validate real PostgreSQL transactions; kill/restart at every
admission/effect/commit boundary; prove no duplicate remote mutation and reconcile
uncertain operations. Then run the approved physical profile with explicit
hardware/software versions. Local tests are not appliance or cluster proof.

Live runtime binding, coordination with legacy/manual writers, and implemented
B08 quiescence/read-back observers for retained reservations remain required.
