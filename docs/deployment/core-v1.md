# Post-deployment core baseline (B11)

Status: strict core admission, existing typed workflow dispatch, independent
evidence validation and B06/B08/B09/B10 integration are implemented and tested
with synthetic providers. No live core observer or trusted execution runtime is
installed. No execution endpoint, pipeline exemption or runtime dependency was
added. Local tests do not establish appliance, cluster or vendor support.

The profile remains classic Foundation VM, exactly three AHV HCI nodes and an
existing Prism Central. Hardware/firmware and all software/build versions are
required inputs. B03's deterministic graph, planning flags, historical blockers
and B04 frozen approval contracts remain unchanged.

## Approved core artifact and controls

The existing `core` binding (`workflow:post-foundation-baseline`) approves actual
configuration bytes by SHA-256. B11 accepts a strict canonical UTF-8 JSON subset
of the existing YAML workflow: sorted keys, compact separators, no trailing
newline, duplicate/unknown fields, implicit defaults or secret values; maximum
64 KiB. Use `deployment_intent.canonical_json(config).encode('utf-8')`.

Top-level fields are exactly `ztf_orchestrator`, `target`, `plan`:

- `ztf_orchestrator` must be exactly `workflow_family: post_foundation` and
  `execution_mode: orchestrator_managed_plan`.
- `target` must contain the frozen cluster VIP/name and existing PC IP, with
  exactly `prism_element_ip`, `cluster_name`, `prism_central_ip`, `pe_credential`,
  `cvm_credential`, `pc_credential`. References must be B10's verified desired PE,
  CVM and retained PC names. Actual revisions remain independently pinned by B05.
- `plan` contains exactly `workflow: post-foundation-baseline` and `operations`.
  Every operation contains exactly `id`, `mode`, boolean `reviewed`, and `values`.
  Duplicate operations, disabled entries, unknown controls and alternate targets
  are rejected rather than ignored.

| Control | Classification / explicit values | Existing script |
| --- | --- | --- |
| `health_check` | Required evidence; `mode: evidence`, empty values | No mutating script; actual independent health evidence required |
| `dns_servers` | Required apply; explicit nonempty unique `servers` list | `AddNameServersPe` |
| `ntp_servers` | Required apply; explicit nonempty unique `servers` list | `AddNtpServersPe` |
| `ha_reservation` | Required apply; boolean `enabled`, integer `host_failures` (1 when enabled; 0 when disabled) | `HaReservation` |
| `update_pulse` | Required apply; explicit boolean `enabled` | `UpdatePulsePe` |
| `accept_eula` | Optional apply only with explicit `reviewed: true`, `username`, `company_name`, `job_title`, `enable_pulse` | `AcceptEulaPe` |
| `storage_containers` | Optional apply; explicit list of managed container policies | `CreateContainerPe` |

Servers are bounded lowercase IPv4/FQDN identifiers with no URLs/ports; exact
release compatibility remains a runtime preflight requirement. HA is deliberately
limited to this three-node contract, not an inference of RF or supported failure
tolerance. Validate actual compatibility before execution.

Each managed container requires explicit `name`, `replication_factor` (2 or 3),
integer decimal `advertised_capacity_gb`, integer `reserved_gb`, boolean
`compression_enabled`, `erasure_code` and `on_disk_dedup` (`ON`/`OFF`). Names must
be unique; capacities must be valid bounded integers and reservation cannot exceed
advertised capacity. No RF1, capacity, compression or dedup default is inferred.
The existing script mapper's fixed compression-delay/NFS whitelist behavior is
unchanged; B11 verifies the seven explicitly managed policy fields, not every
possible container property. Platform/version compatibility of RF, EC and dedup
must pass preflight. Unmanaged containers are outside this step's policy and are
not copied into its journal summary. The observer must supply a bounded unique
inventory (at most 128 entries) and every requested managed name.

EULA acceptance is never inferred from the overall deployment request. An approved
acceptance operation must precede `update_pulse`, and its telemetry value must
match the explicit Pulse policy. Without an acceptance operation, independent
read-back must prove EULA already accepted; there is no fallback auto-acceptance.

PC registration remains a separate graph step. `register_prism_central` is rejected
in core even though the legacy workflow supports it. `data_services_ip` is also
rejected: this first profile's B07 lock registry does not reserve a newly requested
data-services IP. Add an approved allocation/locking contract before supporting
that change. Manual, blocked, security, certificate and other control families
cannot be smuggled into this artifact.

## Dispatch and completion

B05 validates the strict artifact before consuming the B04 dispatch receipt,
requires B10's verified credential summary and binds its desired revisions to the
isolated runtime. Existing `PostDeploymentCommand` and the existing server bridge
continue to execute the approved workflow synchronously under the runtime lease.
Core now rechecks active revisions after the handler returns as well.

Administrator/run ownership, independent frozen-plan approval, expiry/revocation,
single-use receipt, maintenance mode, legacy workflow approval, runtime/build/
hardware checks, supported script/operation allowlists and actual mutation fencing
remain required. The existing worker checks fencing before each subprocess.
No alternate script launcher, arbitrary provider selector or mutable-name fallback
was added. A live runtime must pin the **actual consumed** secrets and isolate
legacy YAML/global configuration; reference labels alone are insufficient.

Handler success does not complete `core_baseline`. `CoreVerifier` requires:

1. Typed independent `CoreEvidence` bound to the run, plan, step input and learned
   cluster UUID, with actual approved core artifact bytes.
2. Exact active-reference digest derived from B10's verified role-to-reference map.
   The observer must pin and verify the actual revisions, not copy expected labels.
3. Exact DNS/NTP membership (order independent), HA enable/count, Pulse state,
   EULA accepted and independently proven health.
4. Exact read-back of every explicitly managed container policy; missing, duplicate,
   differently typed or differing values block completion. Unmanaged names may exist.
5. Fresh B09 PE read-back using the approved replacement PE credential and retaining
   the learned cluster UUID and exact three-node formation contract.

Proofs must follow the current reserved attempt/recovery challenge and be no more
than five minutes old. B06 repeats validation at commit. Rejected proof after
dispatch leaves an uncertain step, spent authority and quarantined full target
set; partial evidence is not recorded as successful. Later B06 steps require a
validated core summary. Historical records remain inspectable, but metadata-only
legacy completion cannot authorize further execution.

Existing DNS/NTP scripts add servers. If extra servers remain, exact read-back
fails; do not silently remove them or weaken matching. Preflight should identify
such conflicts and require a separately reviewed remediation. A script return
code, job diagnostic, TCP response or manual checkbox cannot replace read-back.
Core health is a bounded provider-defined service check; it is not full NCC,
resiliency, restore, workload or final acceptance certification.

## Trusted observer and recovery composition

```python
verifier = CoreVerifier(
    core_observer, pe_probe, credential_summary_for_run,
    CredentialVerifier(credential_observer, pe_probe, other_verifier),
)
reconciler = FormationReconciler(
    pe_probe, CoreReconciler(
        core_observer, CredentialReconciler(credential_observer, existing_b08_reconciler),
    ),
)
```

`credential_summary_for_run(run_id)` must read trusted, owner-bound durable B10
evidence, not HTTP data. Keep the other B09/control verifiers in `other_verifier`.
The core observer implements `observe(intent, graph, run_id, credential_summary)`
and returns `CoreEvidence` with normalized `CoreState`. It must use authenticated
read-only vendor APIs/commands, verified TLS and pinned SSH where applicable,
bounded requests and immutable credential leases. Reject missing, timed-out,
unknown or unsupported responses. Implement version-specific adapters from
approved API contracts/captures; no guessed cross-release PE fields are built in.
The engine compares normalized state; it does not install that live adapter.

`Verification` and `StepReadback` gain optional typed `core` evidence; it is
mandatory only for newly completed/recovered core steps and forbidden elsewhere.
Core steps also require fresh formation evidence. The sanitized journal summary
contains the approved artifact, managed state, active-reference digest and scope/
time bindings. It contains no secret material or raw transport responses.
Journal root 1.2, B03/B04 and public HTTP schemas remain unchanged; these are
additive evidence fields and stricter completion gates.

B08 still proves all workers, children and remote operations stopped, full-scope
exclusion, actual inputs, live approval, exact challenge/snapshot/fence CAS and
every previously verified control. `CoreReconciler` supplies fresh read-back
inside that lease. B09 then refreshes formation using B10's replacement PE
revision. Fully completed core work may be recorded without reapplying scripts.
Partial/drifting/unknown core work stays quarantined; there is no automatic replay
or rollback of consumed dispatch. Unspent `not_started` retry and independently
proven terminal release retain the original B08 rules.

## Acceptance and live UAT gates

1. Confirm the exact hardware/software/build profile and inspect the approved
   artifact, B10 transitions, EULA authority and Pulse choice before freezing it.
2. Install the trusted isolated runtime and independent version-specific observer.
   Prove actual API field semantics, server normalization, container units/policies,
   health criteria, TLS/SSH identity and immutable revision handling on that release.
3. Exercise the existing legacy validator/script mapper with the strict artifact.
   Verify DNS/NTP, HA, Pulse, EULA and every selected container through independent
   read-back, and prove existing PC registration was not changed by this step.
4. Inject wrong targets, changed artifact/revisions, expired/revoked approvals,
   maintenance/legacy approval failures and lost fences. No rejected admission may
   launch a subprocess or mutate infrastructure.
5. Interrupt each script boundary and the verification/commit boundary. Complete-only
   resume must refresh B09/B10/B11 without a second baseline application. Partial
   changes, stale workers/proofs and unreachable targets must retain quarantine.
6. Validate shared PostgreSQL races and appliance restart/recovery under controlled
   cluster UAT. Local mocks and green repository checks do not prove these environments.

Security review covers strict parsing/digests, owner/admin authorization, existing
workflow gates, pinned active credentials, bounded secret-free evidence, exact
state comparison and cooperative fencing. Live observer/runtime correctness and
exclusion of unrelated legacy/manual writers remain material residual risks.
