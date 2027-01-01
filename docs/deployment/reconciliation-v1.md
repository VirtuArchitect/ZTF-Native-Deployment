# Safe deployment reconciliation and resume

B08, Unreleased; application release marker remains v1.8.4. The confirmed profile
remains classic Foundation VM, one three-node AHV cluster and existing Prism
Central, with explicit hardware/software/build versions. This extends the
[controller](controller-v1.md), [typed dispatch](dispatch-v1.md),
[target fencing](locking-v1.md) and [B04 approval ledger](approvals-v1.md).

## Implemented boundary

`DeploymentController.reconcile` coordinates recovery using a trusted,
read-only `DeploymentReconciler` port. No live reconciler is installed. The
server provider hook returns `None` by default; requests fail closed rather
than accepting operator assertions as evidence. No dependency, database table,
infrastructure mutation, remote abort or credential-rotation behavior is added.

The owner can request exactly one of two decisions:

| Decision | Required authority / evidence | Result |
|---|---|---|
| `resume` | Original B04 approval still live, independently approved, unchanged plan/run/owner; complete quiescence; exact runtime inputs and fresh independent read-back. | Resume eligibility under a new fence. No mutation is dispatched by reconciliation. |
| `release` | Authenticated owning administrator; original independent approval/run/plan lineage still intact; complete quiescence and known stable target state proven safe to release. | Retire the run and release all its quarantined resources atomically. No execution authority is granted. |

Release remains possible after approval expiry/revocation so stale authority
cannot trap targets indefinitely. It does **not** renew that authority. A retired
run cannot advance, retry or resume. A new deployment requires a new independent
approval/run and all existing destructive, runtime, artifact and credential
checks. Retirement is not rollback, successful deployment or workload acceptance;
the remaining incomplete/uncertain step states stay visible.

## Recovery sequence

1. Validate authenticated administrator ownership and approval lineage. Resume
   additionally checks live B04 authority before starting inspection.
2. Atomically quarantine the entire retained target set and invalidate old
   cooperative fences. A running attempt becomes uncertain; this records a
   barrier, not a claim that its worker or remote operation has stopped.
3. Persist a challenge bound to action, run/plan, target scope/resources, current
   quarantine generation, step/input digest, attempt ID, start time and exact
   durable-state snapshot. The snapshot includes stop intent and audit changes.
4. A trusted provider inspects actual state under a lease holding exclusion
   against old writers throughout commit. Probe work is read-only; it must not
   start deployment, abort remote jobs, stop processes or change credentials.
5. Require typed evidence matching the exact challenge. Every old worker, child
   process and remote operation must be conclusively stopped; all target identities
   must match the full frozen scope and state must be known. Unreachable endpoints,
   elapsed time, an HTTP timeout or a local `cancelled` job are not quiescence proof.
6. Resume additionally requires actual configuration/image digests, immutable
   credential revisions, installed hardware/software/build context and independent
   read-back of every previously verified step. A completed interrupted step also
   needs its own read-back. Evidence must be observed after challenge creation,
   not in the future, and no older than five minutes at the commit gate.
7. Recheck the lease, approval/lineage and step reservations. Inside the journal
   transaction, compare challenge, snapshot and exact quarantined owner/generation
   again. Recheck proof freshness and apply one decision with its audit checkpoint.

The proof types are trusted backend interfaces, **not JSON request schemas**.
Boolean proof fields are outputs of implemented observers; an administrator
cannot submit them to the API. The provider must establish their truth using
real worker/process/session identity, remote task status and independent target
read-back. Local tests use test doubles and do not establish those live contracts.

## Resume rules and replay protection

- `verified`: record fresh independent evidence and continue at the next step,
  without repeating the completed mutation. Previously verified predecessor
  evidence is refreshed and prior references remain in recovery history.
- `not_started`: reset only an unspent current step to pending, retaining attempt
  history and adopting its existing B04 reservation. If dispatch was consumed,
  retry is denied even when new evidence says no effect occurred. Safe retirement
  plus fresh approval is required; B04 history is never reset or repaired.
- `incomplete`: generic resume is denied. Partial application needs a specifically
  reviewed repair/idempotency implementation; known stable quiescent targets may
  still qualify for retirement.

Missing/changed step reservation IDs or scope are denied. Recovery cannot recreate
recorded missing authority, unspend dispatch, change inputs or skip unsupported /
excluded controls. Existing candidate credential, identity, lifecycle, workload
and protection adapters remain blocked. B05 still verifies actual bytes/revisions
and existing safeguards before any subsequent dispatch. `DEPLOY FOUNDATION VM`
is still required whenever a new cluster-creation attempt is dispatched.

Successful resume rotates to a strictly newer fence generation. Old callbacks
remain stale, even within the same run. If all steps including owner acceptance
are independently verified, the existing final-completion release applies.

## Release, concurrency and failure

Release requires a separate `safe_to_release` observation over the whole scope,
including known stable partial state if deployment was incomplete. It marks the
run `retired`, stores bound retirement evidence and advances the generation before
removing all reservations in the same commit. There is no smaller target list,
timeout takeover or force-unlock flag.

Read-only probes may be superseded after restart or by a newer explicit recovery
request. The old challenge is marked superseded and cannot commit. No previous
mutation is replayed when a recovery worker restarts. A stop request invalidates
an in-flight recovery snapshot, including when stop intent was already set.
Concurrent recovery commits use the same journal transaction/CAS checks as target
ownership; a stale result cannot release or reactivate another owner's fence.

Provider, read-back, authority or snapshot failure retains quarantine and records
a generic blocked checkpoint when possible. A storage failure may leave a durable
inspection or an uncertain response; inspect current state before retrying. If a
provider close/response fails after commit, the service reports that the decision
committed rather than claiming it rolled back. All actions and evidence references
persist across restart; no raw provider errors, passwords, configuration bytes or
remote payloads are copied into recovery history. Recovery is capped at 20 probes
per run, without pruning spent authority or generation history.

## API and schema impact

`POST /api/deployment-runs/{runId}/reconcile` is administrator-only, owner-scoped
and rate limited. Body: exactly `{"action":"resume"}` or `{"action":"release"}`.
It invokes the trusted application provider hook; it never accepts a provider,
evidence document, completion flag, force option or caller-selected target set.
Missing live provider returns 503. Invalid input is 400, unauthorized/wrong
owner/live approval is 401/403, and stale/ineligible recovery is 409. Successful
responses retain `executionEnabled: false`: reconciliation does not submit jobs.
GET remains available for incident inspection, including after expiry/retirement.
Existing execution and approval APIs retain their safeguards.

The journal root advances to **1.2**. Existing 1.1 journals upgrade atomically
without changing lock ownership/generations. Existing 1.0 journals first receive
the B07 protection rules; conflicting started legacy ownership still fails closed.
Per-run, B03 and B04 contract markers remain 1.0. Additive run fields include
`reconciliations` and `retirementEvidence`; `retired` is a new terminal run state,
never a step success state. Stop old workers before upgrading; do not restore an
old journal/approval ledger or reset epochs while operations may be active.

## Verification, security review and remaining UAT

Run `python -m pytest tests/test_deployment_reconciliation.py tests/test_deployment_locks.py tests/test_deployment_controller.py tests/test_deployment_dispatch.py tests/test_deployment_approvals.py tests/test_storage_backend.py -q`.

Focused tests exercise interrupted and uncertain recovery, completed-step resume
without duplicate mutation, unspent-only retry, expired/revoked retirement,
quiescence/input/read-back negatives, malformed/stale/replayed evidence, changed
authority, concurrent probes, stop races, restart, commit/close failures, journal
upgrade and authenticated API behavior. A conditional PostgreSQL test covers
resume and competing release decisions when `ZTF_TEST_DATABASE_URL` is configured.

Security review covers role/ownership checks, independent B04 lineage, live resume
authority, strict server-generated scope/challenges, lease-bound fresh observations,
single-use dispatch history, atomic generation/release, no arbitrary file/command
inputs, sanitized errors and no new dependencies. Artifact/credential/scripting
safeguards remain on the normal B05/B06 path.

Live readiness still requires implemented observers proving actual process and
remote-task quiescence, complete independent step verifiers (including B09),
isolated/pinned runtime inputs, coordination with legacy/manual writers, real
PostgreSQL race testing and appliance failure/restart UAT at every commit boundary.
Cooperative fences are not vendor API compare-and-swap tokens. No local test result
here proves safe physical cluster recovery or vendor support.
The [B09 formation adapter](formation-v1.md) now supplies independent PE
read-back inside the B08 exclusion lease. Its local contract tests do not supply
live quiescence evidence or validate an unconfirmed PE release.
The [B10 lifecycle extension](credentials-v1.md) now admits complete-only
credential-step read-back under the same B08 lease. Partial rotation cannot be
replayed; typed lifecycle evidence and fresh B09 formation using the approved
replacement PE reference are required. Recovery history stores bounded step
references; the sanitized approved reference-only artifact is retained with
credential-step evidence, without secret bytes.
The [B11 core baseline](core-v1.md) adds complete-only core read-back under the
same exclusion lease. It refreshes actual settings/health and B09/B10 bindings;
partial core work cannot replay consumed scripts or release quarantine by itself.
The [B12 network baseline](network-v1.md) adds complete-only network/host read-back
and learned UUID continuity. It refreshes B09/B10/B11 under the same lease; partial
VLAN creation or management loss cannot trigger replay or unlock by itself.
