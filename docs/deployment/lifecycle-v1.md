# Post-deployment lifecycle readiness (B18)

Status: strict readiness admission, dedicated typed evidence dispatch, independent
inventory/NCC/precheck verification, pinned compatibility material and B06-B17
complete-only recovery are implemented. Synthetic tests exercise secret, CA and
compatibility leases plus an actual isolated SSL context. No live lifecycle reader,
readiness handler or trusted deployment runtime is installed. Default execution
remains disabled. Local tests are not appliance, vendor or production validation.

The confirmed profile remains classic Foundation VM, exactly three AHV HCI nodes
and an existing Prism Central. All hardware/firmware/software versions and runtime
builds remain required frozen inputs. B03's deterministic graph, candidate binding,
planning flags and public intent schema are unchanged.

## Control classification and limits

| Control | B18 treatment |
| --- | --- |
| Lifecycle inventory, NCC and precheck acceptance | Evidence-only; complete fresh reports, settled tasks, zero critical/warning findings |
| Compatibility decision | Approved immutable offline profile snapshot, exact actual bytes and current validity; independent input validation |
| Registration | Current frozen PE/PC relationship must remain connected and synchronized; no registration repair |
| Inventory/NCC/precheck job generation | External separately controlled process; this reader and handler may collect/read settled evidence only |
| Inventory refresh, catalog synchronization and downloads | Not admitted as B18 operations; no automatic online lookup |
| AOS/AHV/PC/LCM/NCC upgrades or firmware updates | Not admitted; readiness does not authorize any update |
| Reboot, power, maintenance changes, remediation or rollback | Not admitted; pending update/reboot state blocks readiness |
| Missing or unsupported platform/version/source evidence | Fail closed; no guessed defaults, warning override or best-effort acceptance |

No generic post-deployment, Foundation Central/FCA lifecycle runner or update script
is reused. A successful job or approval receipt cannot establish readiness. B18
adds acceptance contracts; it does not make external report generation, lifecycle
updates or the entire deployment unattended.

## Approved lifecycle artifact

The existing `lifecycle` binding (`candidate:lifecycle.v1`) pins exact canonical
UTF-8 JSON by SHA-256, at most 64 KiB. Canonicalize with
`deployment_intent.canonical_json(value).encode('utf-8')`, without a trailing newline.
Top-level metadata and targets match [B11](core-v1.md), using B10 active PE/CVM and
retained PC reference names. B10-B17 typed evidence must validate transitively.

`plan` has `workflow: lifecycle-readiness` and exactly one operation:
`id: lifecycle_readiness_evidence`, `mode: evidence`, boolean `reviewed`, and `values`:

- `adapter_contract: lifecycle-readiness-readback.v1`.
- `trust_bundle` and `minimum_tls`: exactly B15's approved immutable CA reference
  and TLS minimum. No new trust or downgrade is introduced here.
- `endpoints`: exactly the B15 entries for frozen PE VIP and existing PC IP,
  preserving address, port 9440, server name and leaf fingerprint.
- `compatibility`: exactly immutable `name`, `version`, lowercase SHA-256 `sha256`
  identifying actual approved offline snapshot bytes. Floating references rejected.

Unknown/duplicate fields, extra operations, passwords, URLs, paths, commands,
upgrade targets and relaxed modes are rejected. Changed expected inputs or snapshot
revisions require a new frozen plan and approvals; B08 cannot rewrite them.

## Compatibility snapshot

`CompatibilityBundle(name, revision, data)` contains actual bounded canonical UTF-8
JSON bytes, not a mutable label or caller-asserted digest. The record has exactly:

- `contract: deployment-lifecycle-compatibility.v1` and the frozen `profile_id`.
- `hardware`, `software`, `builds`: exact full frozen intent sections, including all
  firmware versions, required software versions and runtime commit identities.
- `source`: exactly immutable `name`, `version`, `sha256` documenting the reviewed
  source record. Unknown/floating source references are rejected.
- `support: supported`; unsupported, unknown, boolean or absent decisions reject.
- `valid_from`, `valid_until`: explicit UTC-compatible instants, current validity,
  and a bounded window of at most 90 days.

This is an operator-approved profile compatibility snapshot, not an automatic vendor
attestation or a replacement for current vendor compatibility sources. The trusted
external preparation process must establish source authenticity, document digest,
release/HCL interpretation and approval for the whole profile. The orchestrator
checks the frozen record's bytes, context, revision, explicit decision and validity;
it does not fetch or independently authenticate a vendor document from a source
label. That provenance work remains a controlled-UAT prerequisite. The 90-day bound
is a local contract choice, not a vendor guarantee or software support lifetime.

The snapshot cannot authorize an upgrade, select new versions, refresh itself or
silently substitute a newer matrix. Actual bytes and current validity are checked
before dispatch, after runtime context validation, after the handler, during
independent observation and recovery. Historical proof remains inspectable if its
snapshot was valid at observation time; it is not ongoing readiness authority.

## Dispatch and safeguards

`LifecycleReadinessCommand` has step ID, exact artifact bytes, dispatch ID and full
execution fence. `DeploymentDispatcher(..., lifecycle_readiness=None)` is disabled
by default. An absent trusted handler fails before consuming a claim; no legacy
fallback is possible. The optional internal port must collect/read settled readiness
evidence only, without submitting inventory, NCC, precheck or update jobs.

`RuntimeLease.lifecycle_compatibility(name, revision)` returns actual immutable
`CompatibilityBundle` under the runtime lease. Admission validates B17 and all
prior typed summaries, exact lifecycle bytes, B15 actual CA material and the current
compatibility snapshot. Active B10 revisions, trust and compatibility are rechecked
immediately before single-use dispatch and after handler completion.

Existing owner/admin, independent frozen B04 approval, expiry/revocation, maintenance,
legacy approvals, allowlists, runtime compatibility and full B07 target fencing
remain. The current runtime must hold actual credentials, material and writer
exclusion through execution; mutable global configuration lookup is insufficient.
Failure after a spent claim or possible effect remains uncertain and quarantined.
No new runtime dependency or public execution endpoint is added.

## Independent acceptance

`LifecycleProbe(secrets, trust_store, compatibility_store, reader, configurations, clock)`
leases exact actual B10 active PE and retained PC secrets, B15 public CA material and
approved compatibility bytes. Secret leases expose `.credential: SecretMaterial`;
CA and compatibility leases expose `.material`; every lease has `check()->None`.
All remain active through observation, are rechecked afterwards and close on failure.
PE admin is enforced; the retained PC account name remains as verified in B10.

The SSL context uses approved CA bytes only, chain/hostname verification, no CN
fallback and approved protocol bounds. Verification flags, bounds and CA anchors
cannot be weakened during a read. The release-specific trusted port is:
`read(intent, cluster_uuid, materials, tls_context, policy) -> LifecycleState`.
It must verify frozen IP/port/SNI, exact SAN/leaf and chain before authenticating,
use supplied secrets, and perform bounded read-only requests with complete pagination.
No redirects/proxies, discovered destinations, arbitrary paths/commands or writes.
No live implementation or release-specific REST mapping is supplied.

Acceptance requires:

1. Exact formed cluster UUID and frozen PC UUID/IP; current PE association and PC
   managed-cluster identity remain connected and synchronized as established in B17.
2. Complete inventory for exactly three unique nodes, each preserving its serial,
   host/CVM association and B16 hardware system UUID, exact AOS/AHV and firmware.
   Hardware system UUIDs are not interchangeable with arbitrary Nutanix node IDs.
3. Exact PE AOS/AHV/NCC/LCM versions and PC PC/LCM versions. This first profile has
   one supplied LCM baseline for both endpoints; differing deployments block until
   a separately designed profile explicitly represents them.
4. No running inventory/update task, no reboot required, healthy cluster, passed NCC
   and prechecks, and exactly zero critical and warning findings. Unknown/warning
   interpretation must be established for the exact release; never silently map it
   to a pass or add an acknowledgement override.
5. Independent inventory, NCC and precheck report digests with completion times
   within five minutes, no future timestamps, and after the attempt/recovery challenge.
   Old B13 NCC evidence cannot substitute for this fresh B18 report.
6. Actual observed PE/PC endpoint leaf pins and negotiated TLS match B15 policy;
   successful independent PE/PC authentication and current approved compatibility.

Readiness reports must be generated by an external separately approved process and
made available within the fresh observation window. A missing, incomplete, stale or
unknown report blocks. This contract never launches a job to make the check pass.
Complete synthetic examples are in `tests/deployment_lifecycle_fixtures.py` and do
not constitute deployment defaults or vendor compatibility recommendations.

`LifecycleVerifier` composes outside RegistrationVerifier and requires fresh B09
formation with B10 active PE material. Proof binds run, plan, step input, cluster UUID,
active reference digest, B17 input, trust and compatibility digests, exact approved
artifacts, fresh observation and nonce. Validation repeats at atomic commit.

Private journal metadata adds optional `lifecycle` evidence; root 1.2, run 1.0 and
public intent remain unchanged. Store bounded approved policy/snapshot and normalized
report metadata, never passwords, PEM or raw inventory/NCC/precheck reports. Historical
missing typed metadata is inspectable but cannot admit later stages. Corruption fails
closed. Snapshot expiry after observation does not rewrite historical evidence.

## Recovery and controlled UAT

Compose `LifecycleReconciler` outside Registration/Hardware/Certificate/Security/
Monitoring/Network/Core/Credential reconcilers, inside Formation and B08's continuous
quiescence lease. Resume requires fresh complete prior proof, B16 identity and B17
registration continuity, live B04 approval, stopped local/remote work, unchanged
inputs/revisions/trust, current compatibility, fresh reports after the new challenge,
fresh PE proof and a new fence. Spent handlers are never replayed. Partial, pending,
unknown or stale state stays quarantined. Terminal retirement/release retains B08's
separate independent safe-release requirements and does not manufacture readiness.

Controlled UAT must prove exact platform/build support and source provenance;
PE/PC LCM inventory/version/UUID normalization and full pagination; externally
controlled fresh report delivery; NCC/precheck status and finding interpretation;
TLS identity before authentication and actual pinned material; bounded read-only
I/O with no submissions/downloads/updates; pending/reboot/partial rejection;
approval, revision/trust/snapshot expiry and fence races through the real runtime;
complete-only recovery without replay; appliance/API integration and PostgreSQL
concurrency when used. Live ports and these UAT activities remain separate work.

B19 [workload standards](workload-v1.md) consumes this typed readiness proof and
the same pinned compatibility snapshot before reference-VM acceptance.
