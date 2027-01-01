# Post-deployment network baseline (B12)

The following [monitoring baseline](monitoring-v1.md) consumes verified B12
evidence and learned network UUIDs without relaxing manual monitoring controls.

Status: strict VLAN admission, existing typed workflow dispatch, independent
network/host read-back, durable network UUIDs and B06/B08/B09/B10/B11 integration
are implemented with synthetic tests. No live network observer or trusted runtime
is installed. No execution endpoint or dependency was added. Local checks do not
establish cluster, appliance or vendor compatibility.

The confirmed classic Foundation VM / three-node AHV HCI / existing PC profile
still requires explicit hardware, firmware and every software/build version.
B03 graph/planning flags, B04 approvals and B07 locking/fencing remain unchanged.

## Scope and classifications

| Control | B12 treatment |
| --- | --- |
| VLAN VM networks | Apply through existing `pe-network-baseline` / `CreateSubnetPe`, with independent read-back |
| Existing bridge, MTU, bond and uplinks | Read-only preflight and verification on all hosts; no reconfiguration |
| Management reachability | Prove continuity on all hosts plus fresh B09 formation |
| Switch descriptions / uplink intent | Existing manual controls stay manual; not admitted as apply operations here |
| LACP sequence | Remains blocked, even with review acknowledgement |
| IPAM, DHCP, overlays, routing, arbitrary switches | Unsupported by this first profile; separate approved scope/adapters required |
| Physical trunks and VM data-plane tests | External preparation and later controlled UAT; no physical-switch mutations here |

No manual checkbox or script status is verification. VLAN/link evidence does not
establish VM traffic, migration, isolation, failover or application readiness.

## Approved artifact

The existing `network` binding (`workflow:pe-network-baseline`) approves exact
bytes by SHA-256. Use canonical UTF-8 JSON with sorted keys/compact separators,
no trailing newline, duplicate/unknown fields, maximum 64 KiB. Canonicalize with
`deployment_intent.canonical_json(config).encode('utf-8')`.

Top-level fields are exactly `ztf_orchestrator`, `target`, `plan`, `attachment`:

- `ztf_orchestrator`: exactly `workflow_family: post_foundation` and
  `execution_mode: orchestrator_managed_plan`.
- `target`: the exact frozen cluster/PC shape from [B11](core-v1.md), using B10's
  verified desired PE/CVM and retained PC names. Revisions are checked separately.
- `plan`: `workflow: pe-network-baseline` and one operation: `id: vm_networks`,
  `mode: apply`, boolean `reviewed`, `values: {networks: [...]}`.
- Each network: exactly `name`, `subnet_type: VLAN`, integer `vlan_id`. Require
  1–64 entries, unique bounded names and VLAN IDs in 1–4094. No VLAN zero,
  string/bool coercion, defaults, IPAM or DHCP fields.
- `attachment`: exactly `bridge`, `mtu`, `bond_mode`, `uplinks`. Require explicit
  `bridge: br0`, integer MTU in 1500–9216, existing bond mode `active-backup` or
  `balance-slb`. These are bounded contract choices, not universal support claims.
  They describe existing state and authorize no bridge/MTU/bond changes.
- `uplinks`: exactly one entry per frozen AHV host IP, each containing `host_ip`
  and 2–8 unique bounded physical `interfaces`. Actual identity and compatibility
  must be proven by preflight, not guessed from names.

An example entry is `{"host_ip":"192.0.2.21","interfaces":["eth0","eth1"]}`.
This is synthetic and incomplete, not a hardware recommendation. Supply actual
verified topology and all fields before freezing the complete canonical artifact.

The legacy mapper does not consume attachment metadata or select arbitrary
switches. The runtime must prove its actual default attachment is approved `br0`.
Ambiguous switches, existing name/VLAN conflicts, management/reserved VLANs,
unsupported modes/releases or unverified underlay design block before dispatch.
Do not change host networking to make preflight pass.

## Admission and independent acceptance

B05 requires valid durable B10/B11 summaries, actual network bytes, frozen plan,
live B04 approval, owner/admin, unspent receipt, full fence and pinned active
revisions. Runtime `verify_network_attachment(config, cluster_uuid) -> None` must
prove default-switch mapping, physical interfaces, host attachment, capability
and collision policy read-only, holding exclusion through dispatch. A missing
method/non-None result blocks without consuming authority. Labels alone are not
actual secret pinning or actual attachment proof.

The existing `PostDeploymentCommand`/server bridge retains maintenance, independent
legacy approval, validation, allowlists and fencing before each subprocess. Active
revisions are checked again after the handler. No launcher or pipeline bypass was added.

`NetworkVerifier` requires typed `NetworkEvidence` bound to plan/run/step, learned
cluster UUID, B10 active-reference digest, B11 core input digest and approved bytes:

| Evidence | Required read-back |
| --- | --- |
| Managed networks | Exact names/count; unique canonical nonzero UUIDs; VLAN type, exact integer VLAN, `br0`, IPAM explicitly disabled |
| Hosts | Exactly all three intended hosts; exact bridge, integer MTU, bond, interface membership; selected links up |
| Management | Every host independently reachable through the approved management path |
| Cluster | Fresh B09 using B10's replacement PE revision, unchanged UUID/membership/versions |
| Dependencies | Validated B10/B11 summaries and exact active-reference/core-input bindings |

Ordering is immaterial. Missing/duplicate/extra or differently typed managed data
fails closed. The observer returns the managed subset; preflight must examine
existing inventory for conflicts. Use authenticated read-only vendor APIs/commands,
verified TLS, B10's pinned SSH keys where applicable, bounded requests and immutable
revisions. Missing/unknown/unreachable data is not success. Version-specific response
adapters require validated contracts/captures; no vendor API fields are guessed here.

Evidence must follow the attempt/recovery challenge and be at most five minutes
old. B06 repeats validation at commit and atomically stores the sanitized summary
and `formedNetworkIds` (name to discovered UUID). Later read-back must retain IDs,
not merely name/VLAN/bridge similarity. Corrupt IDs/dependencies block read/advance.
Later steps require network evidence. Historical metadata-only runs remain
inspectable but cannot authorize further work from old success labels.

## Recovery and composition

```python
verifier = NetworkVerifier(network_observer, pe_probe, dependencies_for_run, other_verifier)
reconciler = FormationReconciler(pe_probe, NetworkReconciler(
    network_observer, CoreReconciler(
        core_observer, CredentialReconciler(credential_observer, existing_b08_reconciler),
    ),
))
```

Preserve B09/B10/B11 and other verifiers in `other_verifier`.
`dependencies_for_run(run_id)` returns trusted owner-bound B10/B11 summaries,
never HTTP assertions. The observer implements
`observe(intent, graph, run_id, credential_summary, core_summary)` and proves actual
state using the active pins.

B08 still requires worker/child/remote-operation quiescence, full scope/input proof,
continuous exclusion, live approval, exact challenge/snapshot/fence CAS and fresh
read-back of every verified control. Network/core/credential observers refresh
inside that lease; B09 refreshes formation. Changed learned network UUIDs are rejected.

Complete VLAN creation may be recorded without another `CreateSubnetPe` call.
Partial creation, drift, management loss or uncertainty retains quarantine. No
automatic create/delete/reconfigure replay or rollback exists. Unspent `not_started`
retry and proven terminal retirement retain B08's rules; reachability alone cannot unlock.

`Verification`/`StepReadback` gain optional typed `network` evidence, required only
for network completion/recovery and forbidden elsewhere. Network steps also require
formation evidence. Additive metadata contains approved artifact, managed state,
dependency hashes and learned IDs, without secret material/raw responses. Journal
root 1.2, B03/B04 and public HTTP schemas remain unchanged.

## Live UAT gates and security review

1. Confirm exact hardware/firmware/software/builds and actual VLANs, existing
   bridge/MTU/bond/interfaces and approved credential references.
2. Validate default-switch resolution, physical interfaces, reserved/name/VLAN
   conflicts, actual API fields, MTU/VLAN compatibility and physical trunks. No
   host or physical-switch reconfiguration is authorized here.
3. Prove legacy approval/maintenance/validation gates, isolated actual secret use
   and per-subprocess fencing. Failed admission must not launch creation.
4. Independently read every managed UUID/VLAN and host attachment; prove management
   and B09 continuity. Test VM traffic/isolation/migration/failover separately.
5. Interrupt between creates and around verification/commit. Complete-only resume
   must refresh B09/B10/B11/B12 without another create. Partial state, replacement
   UUIDs, stale evidence and active operations must retain locks.
6. Validate shared PostgreSQL races and appliance restart/recovery on an isolated
   real cluster. Local mocks do not establish these environments.

Security review covers bounded parsing/digests, owner/admin authorization, unchanged
approval/fencing, pinned revisions, exact comparisons, UUID continuity and secret-free
summaries. Runtime/observer correctness and exclusion/coordination of legacy/manual
writers remain residual risks. Fencing is cooperative, not vendor-side CAS.
