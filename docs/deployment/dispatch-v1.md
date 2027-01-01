# Typed deployment dispatch v1

B05 implementation, Unreleased; application release marker remains v1.8.4.
The confirmed profile is classic Foundation VM, one three-node AHV HCI cluster
and existing Prism Central. Hardware, firmware, software and build versions
remain required inputs. Synthetic tests are not compatibility recommendations.

`deployment_dispatch.py` provides an internal synchronous dispatch boundary.
`server._deployment_dispatcher` binds it to the existing Foundation VM and
post-foundation job handlers. This is not a new submission API, generic command
runner, scheduler exemption or pipeline approval bypass. There is **no installed
live runtime provider**. The factory's default runtime is `None` and admission
fails closed. Existing jobs and pipelines continue to use their existing paths.

## Typed routing

| Graph step | Command / existing workflow |
|---|---|
| `create_cluster` | `FoundationVMCommand` / `cluster-create-foundation-vm` |
| `core_baseline`, `pc_registration` | `PostDeploymentCommand` / `post-foundation-baseline` |
| `network_baseline` | `PostDeploymentCommand` / `pe-network-baseline` |
| `monitoring` | `PostDeploymentCommand` / `pe-monitoring-baseline` |
| `certificates` | `PostDeploymentCommand` / `pe-certificate-baseline` |
| `hardware_oob` | `PostDeploymentCommand` / `hardware-out-of-band-baseline` |
| `credentials` | `CredentialLifecycleCommand` / trusted [B10 lifecycle handler](credentials-v1.md); no default live adapter |

Preflight, formation verification, credential lifecycle, combined identity/security,
lifecycle, workload, protection, acceptance and handoff are not routed to an
arbitrary legacy handler. Several mapped workflows retain manual/evidence-only
operations. A mapped workflow is not proof that all its controls are automated.
Excluded controls require a separate acceptance mechanism and are blocked here.
The dedicated B10 command uses an explicitly installed lifecycle engine; it is
not routed into an arbitrary legacy workflow. Post-B10 dispatch binds independently
verified desired revisions rather than silently substituting mutable references.
The [B11 core contract](core-v1.md) validates actual core bytes and B10 active
references before consumption, rechecks revisions after the legacy handler and
requires independent B06 read-back. No existing server/workflow gate is bypassed.
The [B12 network contract](network-v1.md) requires B10/B11 dependencies, strict
VLAN bytes and read-only attachment preflight before dispatch, preserving
manual/blocked controls and rechecking active revisions afterward.

## Admission order and trusted runtime contract

1. Revalidate the stored frozen plan and B04 approval: administrator, run owner,
   independent approval, validity window, scope and exact step reservation.
2. Reject unsupported/excluded steps. Cluster creation requires the exact
   `DEPLOY FOUNDATION VM` phrase again.
3. Acquire a trusted backend runtime lease scoped to approval and run. Verify
   predecessor **independent verification evidence**, bound to predecessor input
   digest. A B04 claim or successful job is insufficient.
4. Read configuration bytes, enforce one MiB / UTF-8 and compare SHA-256 with
   the frozen binding. Stream and hash actual AOS/AHV image bytes for creation.
5. Resolve every intent credential reference, including node BMC credentials,
   and match its immutable revision exactly. Never fall back to mutable aliases.
6. Require the provider to validate translated YAML semantics, all actual target
   identities, image selections, credential references, operations and installed
   hardware/software/build context against the intent. It must isolate the legacy
   ZTF global configuration, pin the actual credentials/images consumed and hold
   target locks for the entire synchronous call. No subsequent mutable lookup
   may change approved inputs. Merely comparing a provider-supplied version label
   or hashing a different image copy does not satisfy this contract.
7. Check the controller's current attempt/stop gate, then atomically recheck B04
   approval, expiry and revocation and spend the dispatch reservation once.
8. Invoke the typed handler synchronously within the lease. The server bridge
   retains job ownership/status, maintenance, legacy workflow approval policy,
   Foundation mutation flag, administrator, destructive phrase, YAML/image/
   credential validation and existing script/operation/compatibility safeguards.

`RuntimeLease` / `DeploymentRuntime` are trusted application ports, not request
schemas. Client JSON cannot supply a provider, verified evidence, credential
revision result or handler callback. The current name-only `global.yml` vault
lookup and shared legacy global-config mirror cannot implement these guarantees;
there is deliberately no adapter pretending they can. Implementing their safe
isolation/pinning and binding the B07 guard to actual consumers remains required
before live admission. B07 supplies the durable coordinator fence for B06 runs.

## Replay, errors and security boundary

The B04 ledger adds an internal `dispatch_claim` consumption inside an existing
step receipt. Its optional `dispatch` contains an ID, administrator and timestamp.
This additive ledger field does not change B03 schemas or enable its graph.
There is no HTTP endpoint to consume it. Concurrent/restarted attempts cannot
spend it twice. A failed handler, late server safeguard failure or lost response
after consumption remains spent and requires reconciliation. A pre-consumption
digest/revision/provider failure leaves the dispatch attempt unspent.

Provider/handler exceptions are replaced by a generic diagnostic; bytes are
excluded from command representations. No credentials are persisted by this
boundary. The admission check is a point-in-time authorization decision, not a
guarantee of interrupting an already active remote operation after revocation.
The future fenced runtime must enforce its stop/authorization policy at remote
mutation boundaries. B06 records uncertainty rather than asserting rollback.

Focused verification: `python -m pytest tests/test_deployment_dispatch.py -q`.
Tests cover typed mappings, real-byte hashes, revision/dependency mismatch,
unsupported handlers, approval changes/expiry/revocation, concurrent replay,
failure after consumption and mocked server bridge safeguards. No Foundation,
Prism, vault or physical cluster is contacted.

## B07 extension

Typed dispatch now requires a bound `ExecutionFence` and runtime lease
`bind_fence` support. The controller supplies durable ownership checks; commands
carry the guard to the synchronous server handlers. See [locking and fencing](locking-v1.md)
for target scope, mutation-boundary checks, quarantine and remaining live-runtime
limitations. B07 does not install a live runtime or relax existing safeguards.
