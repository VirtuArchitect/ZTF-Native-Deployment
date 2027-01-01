# Durable target locking and fencing

B07, Unreleased; application release marker remains v1.8.4. This extends the
[B06 controller](controller-v1.md) and [B05 typed dispatch](dispatch-v1.md).
No runtime dependency, database table or public execution/unlock API is added.
Live runtime/verifier providers remain uninstalled; cluster UAT is still required.
The [B08 extension](reconciliation-v1.md) now implements evidence-bound recovery
and retirement/release using a trusted provider port; no live reconciler is installed.

## Ownership scope

Before reserving its first attempt, a B06 run atomically acquires the **entire**
frozen target set in the same journal transaction as its step reservation:

- B03 cluster inventory identity, case-normalized node serials and PC UUID.
- Cluster virtual IP, every node's BMC/host/CVM IP, Foundation VM IP and PC IP.
  These use one endpoint namespace, detecting cross-role address aliases and
  renamed inventory that still addresses the same machines.

Resources are derived from the validated intent/graph; a request cannot provide
a smaller lock list. Acquisition is all-or-nothing. Conflict rolls back the step
reservation, every target write and sequence increment. Disjoint sets may advance
concurrently. Sharing Foundation VM or Prism Central also serializes deployments:
this conservative profile scope avoids competing imaging sessions and shared PC
operations. It favors safety over throughput.

Locks are owned by approval-bound run/plan identity. Each acquisition gets a
strictly increasing journal generation. The run and each attempt retain the exact
receipt; callbacks additionally check worker/attempt ownership. A new worker may
continue a pending run under the same run lock, but cannot complete another
worker's running attempt. Approval expiry, revocation, stop and elapsed time do
not grant another run ownership.

## Fencing and remote-operation boundaries

`ExecutionFence` carries run/plan identity, generation, full resource scope and
trusted ownership/mutation checks. B05 requires this bound fence and a runtime
lease supporting `bind_fence`; missing support fails closed before dispatch
consumption. The controller checks ownership before and after verification and
inside the final completion transaction. The dispatcher checks before admission
and after the synchronous handler returns.

The internal server bridge passes the guard only in its synchronous in-memory
payload. Foundation checks it immediately before `ipmi_config` and `image_nodes`;
post-deployment checks before each mapped ZTF subprocess. Mutation guards also
recheck the B04 approval and stop intent. Foundation cancellation checks ownership
without requiring continued mutation approval, retaining the existing abort path
for the same owner. A stale owner cannot abort a replacement session.

These are **cooperative application fences**, not vendor API fencing tokens.
Foundation/Prism do not receive or atomically compare this generation. The trusted
runtime must bind the guard to every actual mutation boundary, isolate legacy
configuration/credentials and ensure synchronous quiescence before return. An
already accepted remote operation or running subprocess may continue after a
worker is stopped or fenced. To prevent overlap in that situation, ownership is
never automatically transferred on timeout or failure.

This coordination covers B06 runs and their B05 handlers. Existing direct jobs,
manual infrastructure operations and independent installations do not participate
in this journal and remain outside this guarantee. Live admission must coordinate
or exclude those writers as part of runtime/provider UAT. Existing legacy routes,
mutation flags, administrator/destructive confirmation, workflow approvals,
pipeline restrictions and script allowlists are unchanged.

## Quarantine, release and recovery

Uncertain outcomes and `mark_interrupted` quarantine the complete target set in
the same transaction as the uncertain controller state. Quarantine advances the
generation, invalidates the original token and retains every reservation. The
run's original `targetFence` is lineage; `targetFenceQuarantined: true` indicates
it is no longer usable. Stale callbacks cannot mutate or commit completion.

Only an entirely independently verified run releases automatically, in its final
controller commit. Its receipt remains in history with `targetFenceReleased:
true`; the generation counter is never reset or reused. Stopped/blocked runs
retain reservations, even when no remote effect was observed. Safe retry of a
blocked step stays within the same approved run and fence. There is no timeout,
force-unlock, takeover, or arbitrary public reset endpoint. B08 implements evidence-led
reconciliation/release of retained reservations, requiring confirmation that old
workers, subprocesses and remote operations have stopped. Stop alone is not proof.

## Persistence and upgrade impact

The B07 journal extension introduced contract `1.1`, adding `fenceSequence` and
`targetLocks`; B08 now uses root `1.2` with retained ownership and recovery history.
Per-run/B03/B04 contracts stay
`1.0`; run/attempt receipts and metadata fields are additive. The controller
atomically upgrades the old journal on its next access:

- Pristine pending runs remain unlocked until advancement.
- Previously started, incomplete runs receive reservations before any new work.
- Legacy running, uncertain, stopped and failed runs receive quarantined targets.
- Conflicting started legacy owners fail the whole upgrade without rewriting
  state. Reconcile them before retrying; never select an owner arbitrarily.

Stop old workers before upgrading; old software does not know the fencing
protocol. Malformed, partial or inconsistent registries fail closed without
reinitializing ownership. Completion/write failure retains ownership and the
durable attempt; restart does not replay it.

File storage coordinates processes sharing the same local journal and OS locks.
Multi-host instances require the same PostgreSQL backend/document namespace;
independent data directories or unreliable shared-filesystem locking are not a
distributed coordinator. PostgreSQL uses the existing document row transaction,
so acquisition and attempt reservation share one commit. A configured live
PostgreSQL test is included but skips when `ZTF_TEST_DATABASE_URL` is absent.
Do not restore/roll back a journal or reset its sequence while any old worker or
remote operation may still be active; backup recovery requires reconciliation.

## Verification and security review

Run `python -m pytest tests/test_deployment_locks.py tests/test_deployment_controller.py tests/test_deployment_dispatch.py tests/test_deployment_approvals.py tests/test_storage_backend.py -q`.

Focused tests cover same/partially overlapping targets, serial and IP aliases,
shared Foundation/PC scope, disjoint concurrency, thread/process races, durable
restart ownership, no expiry takeover, uncertain quarantine, stale guards,
all-or-nothing write failure, corrupt registries, monotonic release, runtime
fence binding, server mutation/cancellation guards and legacy upgrades. Mock
providers exercise the controller path without contacting infrastructure.

Security review scope: approval/administrator gates retained, client-supplied
fences/providers rejected, scope derived from frozen inputs, all lock/attempt
mutations transactional, no secrets or artifact bytes in receipts, generic
ownership/storage diagnostics, no automatic takeover, no new dependencies or
public unlock surface. Static security checks supplement the focused tests.
Real Foundation/Prism/subprocess fencing, PostgreSQL races and appliance restart
UAT remain separate evidence from these local tests.
