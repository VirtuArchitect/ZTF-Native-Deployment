# B19 workload standards v1

Status: internal guarded, evidence-only contract for AHV-HCI-FVM-01. No live
workload reader or handler is installed. This does not establish production
support or vendor certification. Hardware, firmware, Foundation, AOS, AHV, PC,
NCC, LCM and build versions remain explicit required deployment intent inputs.

## Scope and control classifications

B19 follows B18 lifecycle readiness and precedes protection/restore, acceptance
and handoff. It verifies 1-16 explicitly approved existing reference VMs by UUID.
It does not declare every VM in the cluster compliant or deploy applications.

| Control | Classification | Required independent acceptance evidence |
| --- | --- | --- |
| VM identity and placement | Evidence only | Exact UUID/name and formed cluster UUID at PE and PC |
| CPU and memory | Evidence only | Exact total vCPU count and memory MiB; integer bounds |
| Boot and guest tools | Evidence only | Exact LEGACY/UEFI, Secure Boot and NGT enabled state |
| Power and settled state | Evidence only | Exact ON/OFF state and no pending operation for each reference VM |
| Networks | Evidence only | Exact ordered NIC network UUIDs, all from verified B12 inventory |
| Storage | Evidence only | Approved storage-container UUID, all VM disks in that container, independently resolved to formed cluster |
| Categories | Evidence only | Exact PC category key/value pairs; no missing, extra or duplicate keys |
| VM creation, resize, migration, power, guest-tools enablement | Manual, outside this contract | Prepare before B19; no pipeline mutation is admitted |
| Images/templates, guest customization, licensing, application tests | Manual, outside this contract | Separate reviewed procedure and acceptance evidence |
| Backup, replication and restore | Separate later step | B19 does not replace protection/restore acceptance |

Disk capacities, CPU topology, guest-agent connectivity, template provenance,
application health and network traffic are not asserted by the current state
contract. NGT enabled does not prove a working guest agent. Controlled UAT must
validate the exact version-specific mapping before enabling a live reader.

## Frozen artifact

The existing `workload` binding retains its B03 contract and SHA-256 in the
unchanged deterministic 16-step graph. Artifact bytes must be canonical UTF-8
JSON, at most 64 KiB, with no duplicate or unknown keys. This is a private
runtime contract; no public intent schema, API route or database migration is
introduced. Historical records remain inspectable; missing typed B18/B19 proofs
cannot authorize later execution, and corrupted stored proofs fail closed.

The top-level keys are `ztf_orchestrator`, `target` and `plan`, following the
B18 target names and B10 desired credential names. `plan.workflow` is
`workload-standards`. Exactly one operation is accepted:
`workload_standards_evidence`, `mode: evidence`, boolean `reviewed`, with values:

- `adapter_contract: workload-standards-readback.v1`;
- the exact B15 PE/PC trust bundle, minimum TLS and endpoint pins;
- the exact B18 compatibility name, immutable revision and SHA-256;
- `vms`: 1-16 unique explicit VM UUIDs, each specifying `uuid`, `name`,
  `num_vcpus`, `memory_mib`, `boot_type`, `secure_boot`, `ngt_enabled`,
  `power_state`, `network_uuids`, `storage_container_uuid` and `categories`.

VM names and category strings are bounded identifiers, not executable text.
CPU values are 1-256; memory is 128-16777216 MiB. These are parser limits,
not vendor sizing recommendations. Secure Boot requires UEFI. NIC network UUIDs
are bounded to 1-8 unique entries; category dictionaries to 1-16 entries.
All values must be supplied and reviewed for the target environment. Synthetic
examples exist in `tests/deployment_workload_fixtures.py`; they are not defaults.

## Approval and execution gates

B04 binds the unchanged frozen plan, workload digest, target scope, step and
single-use receipt. Changed inputs, expiry, revocation, replay, non-owner or
non-admin requests remain rejected. The boolean `reviewed` is planning metadata;
it cannot replace B04 approval. Dedicated `WorkloadStandardsCommand` dispatch has
no generic pipeline fallback and is disabled when its trusted handler is absent.

Admission validates the complete typed B10-B18 predecessor chain, B12 network
UUIDs, exact artifact bytes, current actual compatibility bytes, actual approved
CA material and active credential revisions. Runtime exclusion and B07 fencing
are held across the handler, with revisions, trust and compatibility rechecked.
Independent workload readback and fresh three-node PE formation evidence are
required even when the handler reports success. Proofs are bound again during
atomic journal completion. Unspent rejection blocks; a spent uncertain attempt
quarantines target locks. Public planning execution flags remain disabled.

## Trusted ports and recovery

`WorkloadProbe` leases actual B10 desired PE admin and retained PC material,
B15 approved CA bytes and the immutable B18 compatibility snapshot. It constructs
an approved-CA-only SSL context with hostname verification, no common-name
fallback and approved TLS, and rechecks every lease after observation. Snapshot
validity is checked at observation and at current admission; historical proof is
checked at its original observation time. This approved offline snapshot is not
a vendor attestation; authenticity review remains an external prerequisite.

The injected `reader.read(intent, cluster_uuid, materials, context, policy)` must
independently reconcile PE/PC data for the exact approved VM UUIDs, validate pins
before authentication, cover complete bounded pagination, prove all disks use
the declared storage container owned by the formed cluster, reject unresolved
categories/networks, stale caches, mixed snapshots and pending tasks, and return
`WorkloadState`. No guest credentials, arbitrary URLs, shell commands, VM writes
or remote job submissions are admitted. No default live adapter is provided.

Compose `WorkloadVerifier` outside B18 verification and `WorkloadReconciler`
outside B18 recovery, inside `FormationReconciler` and B08 quiescence/exclusion.
Resume requires fresh independent evidence, the exact recovery challenge and
refreshed predecessor proofs. It never replays a spent handler. Partial evidence,
changed revisions or lost exclusion keep locks quarantined. Terminal safe-release
behavior is unchanged and never asserts workload acceptance.

## Controlled UAT and residual gaps

1. Confirm exact hardware/software versions, API field mappings, permissions,
   pinned endpoints, reviewed standards and external compatibility authenticity.
2. Prepare reference VMs manually. Prove compliant VM sizing, boot, tools, power,
   NIC order, all-disk storage ownership and exact PC categories from independent
   PE/PC reads; reject every intentional mismatch, partial page and pending task.
3. Exercise approval expiry/revocation/replay, concurrent attempts, revision/CA/
   compatibility changes before and after dispatch, wrong-cluster ownership and
   stop/fence loss. Verify no VM write and no generic-handler fallback occurs.
4. Interrupt after receipt consumption. Prove quarantine, complete-only resume,
   fresh recovery nonce and no handler replay. Reject stale or partial recovery.
5. Verify journal reload/corruption behavior and later-step blocking without B19
   typed evidence. Validate PostgreSQL contention with a configured test database.

Repository tests use synthetic ports and reports. Real PE/PC integration,
version-specific behavior, live reference-VM acceptance, PostgreSQL concurrency,
appliance execution and end-to-end production readiness require separate UAT.
