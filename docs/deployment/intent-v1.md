# Deployment intent and execution graph v1

Current application release marker: `v1.8.4`. Contract version: `1.0`.

This developer contract implements B03 for the confirmed `AHV-HCI-FVM-01`
profile: classic Foundation VM, one three-node AHV HCI cluster, static target
addresses and an existing Prism Central instance. It creates a deterministic,
read-only execution graph. It does not authorize, queue or execute work, resolve
credentials, read configuration artifacts, contact infrastructure or establish
hardware/software compatibility. No server route or existing workflow input
format is changed.

Hardware and software versions remain operator inputs. No version or platform
is inferred from the template, the running code or a test fixture. The template
intentionally fails validation until its `null` fields are populated.

## Files and developer commands

- [Intent schema](../../schemas/deployment/intent-v1.schema.json)
- [Graph schema](../../schemas/deployment/graph-v1.schema.json)
- [Operator template](../../examples/deployment/ahv-hci-fvm-01.intent.template.json)
- [Planner and validator](../../deployment_intent.py)
- [Contract tests](../../tests/test_deployment_intent.py)

Run from the repository root with the existing Python runtime:

```bash
python deployment_intent.py --schema intent
python deployment_intent.py --schema graph
python deployment_intent.py --intent reviewed-intent.json
python deployment_intent.py --intent reviewed-intent.json --verify-graph frozen-graph.json
python -m pytest tests/test_deployment_intent.py -q
```

The planner writes JSON to stdout only. The caller can save it to a new chosen
file; the module does not overwrite any configuration. Exit code `0` means the
contract operation succeeded; `2` means invalid/unreadable input. A valid graph
always has `read_only: true`, `execution_enabled: false` and
`status: planning_only`. Do not submit the intent or graph to existing workflow
execution endpoints: they are new contracts, not Foundation native payloads or
post-foundation workflow YAML.

The CLI accepts UTF-8 JSON up to one MiB and rejects duplicate object keys.
JSON is used for a single unambiguous wire representation; YAML aliases, tags
and implicit scalar types are not accepted by this interface.

## Intent fields

All documented fields are required and unknown properties are rejected at every
level. There are no inferred defaults. The exported JSON Schemas describe shape;
`validate_intent()` also applies cross-field and profile rules. External consumers
must perform both validations before using a plan.

| Field | Contract |
|---|---|
| `contract_version`, `kind`, `profile_id` | Exact `1.0`, `DeploymentIntent`, `AHV-HCI-FVM-01`. Unknown versions/profiles fail closed. |
| `deployment_id` | Operator-supplied bounded identifier; no timestamp is generated. |
| `software` | Explicit Orchestrator, ZTF, Foundation, AOS, AHV, PC, NCC and LCM versions. Pinned ZTF 1.x is required for this profile. |
| `builds` | Exact Orchestrator and ZTF Git commit identities, in addition to release versions. This does not attest the running image. |
| `hardware` | Explicit vendor, model and BIOS/BMC/NIC/storage firmware versions. No `autodetect`, `latest`, wildcard `x`, `pending` or `TBD`. |
| `targets` | Foundation VM IPv4, cluster name/VIP, exactly three unique HCI node serials and BMC/AHV/CVM IPv4 addresses; existing PC UUID/IP. |
| `images` | Exact inventory basenames, SHA-256 and AOS/AHV versions matching `software`. No paths, URLs, all-identical placeholder hashes or credential-bearing URLs. |
| `credentials` | Versioned hypervisor, cluster-bootstrap, PE and PC secret references. Every node also supplies a versioned BMC reference. |
| `configuration_bindings` | Every closed binding ID once, its registered configuration contract and non-placeholder SHA-256 of the reviewed artifact bytes. |
| `requirements` | Every profile requirement once, with explicit applicability and exclusion rationale where allowed. |

All target addresses must be distinct unicast IPv4 values; loopback,
unspecified, multicast, all-ones broadcast and IPv6 are rejected in v1. The
planner does not infer subnets, routing, reserved subnet addresses or endpoint
identity from these values. A changed Foundation target, PC UUID, node serial,
address, image, software/firmware/build, secret-reference version or
configuration digest changes the frozen intent and plan identity.

Firmware v1 assumes one homogeneous per-component baseline across the three
nodes. If different nodes/components need different firmware versions or IPv6,
do not invent a combined string to force them into this profile: define and
qualify a later contract/profile revision.
Software and firmware versions must contain a digit as well as satisfy the
bounded version format; textual unknowns such as `TBC` are not version inputs.
Secret-reference versions cannot use mutable aliases such as `current`,
`default`, `active`, `stable` or `HEAD`. Pin an immutable provider revision;
the future resolver must verify that the provider actually enforces it.

## Configuration binding registry

| ID | Configuration contract |
|---|---|
| `foundation` | `workflow:cluster-create-foundation-vm` |
| `core` | `workflow:post-foundation-baseline` |
| `network` | `workflow:pe-network-baseline` |
| `monitoring` | `workflow:pe-monitoring-baseline` |
| `security` | `workflow:pe-security-hardening` |
| `certificates` | `workflow:pe-certificate-baseline` |
| `hardware` | `workflow:hardware-out-of-band-baseline` |
| `registration` | `workflow:post-foundation-baseline` for existing PC registration |
| `credential_lifecycle` | `candidate:credential_lifecycle.v1` |
| `identity` | `candidate:identity.v1` |
| `lifecycle` | `candidate:lifecycle.v1` |
| `workload` | `candidate:workload.v1` |
| `protection` | `candidate:protection.v1` |
| `acceptance` | `candidate:acceptance.v1` |

`workflow:` means an existing input family to reuse, not an admitted controller
step. `candidate:` names a future configuration contract, not an implemented
workflow, command or adapter. B12–B18 must specify and validate those artifact
bodies. B03 binds their reviewed bytes so future settings cannot change without
invalidating the plan, but does not assert these adapters exist.

Before authorizing any real execution through the B04/B05 admission boundary,
a trusted resolver must retrieve each
artifact by its digest, recompute the exact-byte SHA-256, validate its specific
schema, and verify that targets, versions, selected controls and credential
references agree with this envelope. A hash alone does not prove reviewed
content, correct semantics, runtime availability or target compatibility. No
arbitrary file paths, executable names or remote artifact URLs are accepted by
this contract. All bindings are required even for proposed exclusions; those
artifacts should document the applicability decision rather than carry secrets.
The B04 ledger records review and single-use reservations only; its
execution-disabled receipts are not admitted execution authority and do not
satisfy or remove this resolver requirement.

## Execution graph and dependencies

The profile owns the graph. An intent cannot inject steps, handlers, shell
commands, dependency edges or completion flags. Version 1 uses a deliberately
sequential DAG with verified predecessor outcomes:

```text
preflight -> create_cluster -> verify_formation
  -> credentials -> core_baseline -> network_baseline -> monitoring
  -> identity_security -> certificates -> hardware_oob -> pc_registration
  -> lifecycle_readiness -> workload_standards -> protection_restore
  -> acceptance -> handoff
```

Every step carries its configuration binding IDs, full intent-bound input digest,
target resource keys, proposed handler/verifier contract IDs, current
implementation boundary, applicability and named completion-evidence predicate.
The handler/verifier identifiers are candidate interfaces, not callable entry
points. Step completion evidence is a requirement, not a fabricated result.

All steps declare authorization required before future execution and retain the
full conservative resource scope: cluster inventory identity, all three nodes,
and PC UUID. These are keys for B07 lock design, not acquired locks. The new
cluster UUID cannot be known before creation; B09 must verify the actual UUID
against intended membership and bind it to subsequent evidence. PC identity
must likewise be independently verified.

The graph retains B01/B02 profile and applicability review gates, B04 approval,
B05 dispatch, B06 durability, B07 fencing, B08 reconciliation, B09 formation
verification and the applicable task adapter/verifier gaps. B03 cannot remove
these gates or change the existing mandatory-approval pipeline restriction.

## Applicability and incomplete controls

Required declarations are `credentials`, `core_baseline`, `network_baseline`,
`monitoring`, `identity_security`, `certificates`, `hardware_oob`,
`pc_registration`, `lifecycle_readiness`, `workload_standards`,
`protection_restore`, and `acceptance`. Each group must expand to its individual
checklist tasks during B02 and adapter work; these groups are not a substitute
for the 94-task requirement register.

Credentials, core/network baseline, PC registration, lifecycle readiness,
workload standards and acceptance cannot be excluded in this profile. Other
groups can carry a proposed `not_applicable` decision only with a rationale;
B02/B04 must approve it. Excluded steps remain visible in the graph. A future
controller must verify the approved applicability decision before advancing;
it must not silently skip them. Required work uses an empty rationale.

Existing manual, blocked and evidence-only controls retain those boundaries.
Recording a valid graph, proposed exclusion or successful non-mutating checklist
job never means a control was applied or a cluster was accepted. The planning
status cannot be used to claim a fully automated deployment.

## Canonicalization and integrity

Canonical intent JSON uses sorted object keys, ASCII JSON encoding, compact
separators and no non-finite numbers. Configuration bindings and requirements
sort by ID; inventory sorts by case-insensitive serial. Their input ordering
does not change plan identity. String content is not silently rewritten.

- `intent_sha256` binds the complete normalized intent.
- `target_scope_sha256` binds its target inventory and versioned node references.
- `version_context_sha256` binds hardware, software and build identities.
- Each `input_sha256` binds the intent digest, step ID and selected configurations.
- `graph_sha256` hashes the graph body excluding only itself and `plan_id`.
- `plan_id` uses the full graph digest, not a truncated identifier.

`validate_graph(graph, intent)` checks shape and regenerates the exact graph from
the validated intent. Rehashing edited dependencies or handlers does not make
the edited graph valid. Comparing a graph with the wrong frozen intent fails.
These are integrity checks, not signatures or approvals: B04 must authenticate
the actor and bind authorization to the trusted reviewed input/digests.
Future admission must create a separate authorized execution record referring
to this immutable plan. Editing `execution_enabled`, dependency edges or other
fields in a frozen v1 graph invalidates it; the planner is not an enablement
switch for existing execution endpoints.

## Versioning and impact

Intent and graph v1 are new developer/file contracts. Existing workflow YAML,
server APIs, persistent job/storage schemas, approvals and execution routes
are unchanged by B03. B04 adds a separate
[frozen-plan approval ledger](approvals-v1.md); it does not enable execution.
There is no B03 database migration, new runtime dependency or
application release-version change. The addition is recorded under Unreleased;
it is not a new live automation capability.

Incompatible field/profile/graph changes require a new contract version and
explicit validator/migration support. Unknown versions remain rejected. The
schemas are exported from the same factories used by the validator; tests check
that checked-in schema files stay synchronized.

## Validation and security boundaries

The module is independent of `server.py` and uses only the Python standard
library. It does not resolve secrets, invoke subprocesses, make network calls or
write application state. Unknown fields (including embedded password fields),
oversized/malformed/duplicate-key JSON and unsupported types fail validation.
Errors report bounded contract field locations without echoing values, unknown
keys, file paths or parser excerpts. Operators must still keep secret values out
of reference names and rationale text; intent/graph exports contain target
inventory and belong in access-controlled storage.

Tests cover required versions/firmware, invalid profile/targets, unknown fields,
image/version/binding mismatches, proposed exclusions, deterministic freezing,
input mutation, graph tampering, CLI valid/invalid paths and schema exports.
No hardware, installed runtime, compatibility matrix, live mutation or UAT is
validated by these contract tests. B04 binding is implemented separately in the
approval ledger. B05 dispatch, B06/B07 durable ownership and B09–B18
verifiers/adapters remain separate backlog work.
