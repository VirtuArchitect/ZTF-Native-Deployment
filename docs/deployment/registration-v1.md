# Post-deployment Prism Central registration (B17)

Status: strict registration admission, fresh two-sided preflight, existing typed
workflow dispatch, independent PE/PC acceptance and B06-B16 complete-only recovery
are implemented. Synthetic tests exercise pinned secret/trust leases and an actual
isolated SSL context. No live registration reader or trusted deployment runtime is
installed. Default execution remains disabled. Local passing tests do not establish
Nutanix release compatibility, appliance behavior or production readiness.

The confirmed profile remains classic Foundation VM, exactly three AHV HCI nodes
and one existing Prism Central. Hardware, firmware, Foundation/AOS/AHV/PC versions
and builds remain required frozen-plan inputs. The deterministic graph, planning
flags and public intent schema are unchanged.

## Controls and boundaries

| Control | B17 treatment |
| --- | --- |
| `register_prism_central` | Reviewed apply operation, reusing the mapped `RegisterToPc` handler only after fresh conflict-free preflight |
| Already correctly registered | Consume this step's approval claim, skip registration mutation and independently verify both sides |
| Foreign PC, one-sided registration or ambiguous inventory | Block before dispatch; do not adopt, unregister, repair or overwrite |
| PC creation, replacement, upgrade, reconfiguration or credential rotation | Outside B17; existing PC credentials are B10 verify-only |
| Categories, policies, RBAC, licensing and other baseline controls | Outside this operation; cannot be inserted into the registration artifact |
| Partial/uncertain registration | Quarantine and reconcile without replaying the consumed handler |

Only the frozen PE and existing PC management endpoints are in scope. Full B07
ownership still includes the existing PC target and complete node/IP target set;
B17 does not relax concurrency restrictions. Other manual/legacy writers must be
coordinated by the trusted runtime's exclusion mechanism. Handler or task success
cannot establish registration or inventory synchronization.

## Approved artifact and prerequisites

The existing `registration` binding (`workflow:post-foundation-baseline`) pins exact
canonical UTF-8 JSON bytes by SHA-256, at most 64 KiB. Use
`deployment_intent.canonical_json(value).encode('utf-8')`, without a trailing newline.
Top-level metadata and target fields match [B11](core-v1.md), with B10 active PE/CVM
and retained PC reference names. Unknown/duplicate fields, secret values, arbitrary
commands and extra operations are rejected.

`plan` contains `workflow: post-foundation-baseline` and exactly one operation:
`id: register_prism_central`, `mode: apply`, `reviewed: true`, with `values`:

- `adapter_contract: pc-registration-readback.v1`.
- `trust_bundle`: exactly the B15 approved name, immutable version and public CA
  SHA-256 reference; no new or floating trust may be introduced here.
- `minimum_tls`: exactly B15's approved TLS minimum.
- `endpoints`: exactly the B15 entries for the frozen PE VIP and existing PC IP,
  preserving address, port 9440, server name and leaf fingerprint. CVM endpoints
  remain covered by B15 but are not registration API destinations.

B10 through B16 typed summaries must validate transitively before admission. A
review acknowledgement is not B04 authorization. Existing administrator/owner,
independent frozen-plan approval, expiry/revocation, maintenance, legacy approvals,
allowlists, runtime compatibility, revision checks and full target fences remain.
Input/pin/version changes require a new frozen plan and approvals.

## Preflight and dispatch

`RuntimeLease.verify_pc_registration(intent, graph, run_id, dependencies, challenge_id)`
returns typed `RegistrationEvidence` from a fresh `RegistrationProbe` under the bound
fence. The runtime must hold exclusion, exact secret/trust material and target scope
through dispatch. A missing port fails closed. The dispatcher generates a fresh
nonce, requires an observation after the request and within five minutes, and checks
scope, freshness, credential revisions and actual B15 CA material again immediately
before consumption. B04 then atomically consumes the single-use claim.

Preflight permits only:

1. Neither PE nor PC has a matching/conflicting registration; no pending registration
   task and complete conflict-scoped PC inventory. The mapped handler may run once.
2. PE names exactly the frozen PC and PC has exactly one fully connected, synchronized
   matching cluster. Skip the handler and run independent completion verification.

Foreign ownership, one-sided state, duplicate or colliding cluster identities,
unknown/incomplete pagination and pending tasks block. B17 never unregisters or
adopts a cluster. Lost authority, stale preflight or changed revision/trust fails
before claim consumption. After-handler changes or failed independent verification
produce uncertain state and retain quarantined target locks.

The existing `PostDeploymentCommand` passes exact approved registration bytes to
the existing handler. Its legacy mapper produces only `RegisterToPc`, using the
frozen PC IP and B10 retained PC reference. Actual runtime configuration must be
isolated and pinned; mutable name lookup in global configuration is insufficient.
No new generic runner, public execution endpoint or runtime dependency is added.

## Independent readback

`RegistrationProbe(secrets, trust_store, reader, configurations, clock)` leases actual
B10 active PE and retained PC `SecretMaterial` together and actual B15 `TrustBundle`.
PE uses admin; the existing PC account may retain its B10 validated account name.
Leases must expose `check()->None`, retain exact materials/revisions and close on
failure. Trust is an isolated approved-CA-only SSL context with hostname/chain checks,
CN fallback disabled and approved TLS bounds. Secret/trust revisions and context
policy/CA anchors are checked again after reads.

The trusted release-specific read-only port is:
`read(intent, cluster_uuid, materials, tls_context, policy) -> RegistrationState`.
It must connect directly to the frozen PE/PC IPs and verify approved chain, exact
SAN and leaf fingerprint before sending credentials. It must use supplied material,
no redirects/proxies/discovered destinations, no writes and no arbitrary commands.
Read PE registration and PC's own instance UUID plus complete paginated conflict
inventory, checking UUID/name/VIP and every node serial/host/CVM IP collision.
Authentication/authorization errors, missing pages, timeouts, malformed or oversized
responses and unknown state must fail closed. All I/O and pagination must be bounded.

These are mandatory adapter contracts; no live REST endpoint/version normalization
implementation is supplied. The reader is trusted backend code, never client proof.
`inventory_complete: true` must mean independently established complete collision
coverage, not that one successful page or job result was returned.

Completion requires exact PC UUID/IP and approved PC version, observed endpoint
leaf pins and negotiated TLS matching B15 policy, the already formed PE cluster UUID, PE's sole
PC association, exactly one matching PC cluster with exact name/VIP and all three
serial/host/CVM sets with preserved per-node associations, `CONNECTED`, synchronized inventory, no pending registration
task, successful PE/PC authentication, verified TLS and complete collision coverage.
Typed proof binds run, plan, step input, cluster UUID, B10 reference digest, B16 input,
CA digest, exact artifact, fresh observation and nonce. `RegistrationVerifier` also
requires fresh B09 formation with B10's active PE revision. Commit revalidates proof
under current ownership. An empty/unregistered observation can never complete B17.

Private journal metadata adds optional `registration` evidence; root 1.2, run 1.0
and public intent remain unchanged. PC UUID is already frozen; it is never learned
or replaced. Evidence stores approved policy and bounded matching inventory, never
passwords, PEM or complete raw PC inventory. Historical missing typed metadata remains
inspectable but cannot authorize later steps. Corrupt typed metadata fails closed.

## Recovery and UAT

Compose `RegistrationReconciler` outside Hardware/Certificate/Security/Monitoring/
Network/Core/Credential reconcilers, inside Formation and B08's continuous quiescence
lease. Resume refreshes complete prior proof, B16 hardware UUID continuity, and
complete registration using the fresh recovery challenge. It requires live B04
approval, stopped workers/subprocesses/remote work, unchanged scope/revisions/trust,
fresh PE proof and a new fence generation. Partial, absent or foreign registration
cannot complete a spent step. No handler is replayed. Terminal retirement/release
retains B08's separate independent safe-release requirements and spent authority.

Controlled UAT must establish:

1. Exact supported Foundation/AOS/AHV/PC builds, existing PC instance UUID semantics,
   registration APIs, permissions, timeouts, pagination and inventory normalization.
2. Unregistered three-node success, asynchronous task completion and both-side
   inventory convergence; correctly registered state produces no duplicate write.
3. Foreign PC, one-sided state, duplicate UUID/name/VIP/node collisions, incomplete
   pages, disconnected or unsynchronized inventory and pending tasks reject.
4. TLS SAN/chain/leaf verification before authentication, actual pinned PE/PC material,
   denied/old credentials and revision/trust races; no secret logging or unrelated writes.
5. Actual owner/admin, maintenance, approval expiry/revocation, replay and overlapping
   target rejection through the full runtime and legacy handler bridge.
6. Interrupted complete-only recovery, B16 identity drift, changed PC identity and
   safe terminal release under proven quiescence, without unregister/adoption/replay.
7. Appliance/API integration and PostgreSQL concurrency when that backend is used.

Live readers/runtime adapters and controlled-lab UAT remain separate work. This
stage does not establish fully unattended deployment or vendor support.

The next [lifecycle readiness step (B18)](lifecycle-v1.md) consumes this typed
registration evidence and requires current PE/PC relationship continuity.
