# Post-deployment monitoring baseline (B13)

The next [identity/security baseline](identity-security-v1.md) consumes B13
evidence while preserving manual controls and blocked lockdown/SSH operations.

Status: implemented internal admission, typed dispatch, independent acceptance,
durable evidence and complete-only recovery, with synthetic tests. No live
monitoring observer or trusted deployment runtime is installed. The public
deployment APIs remain execution-disabled. This does not establish appliance,
cluster or vendor compatibility, or complete unattended deployment capability.

The profile remains classic Foundation VM, exactly three AHV HCI nodes and an
existing Prism Central. Hardware, firmware and all software/build versions are
required inputs. B03's deterministic graph and planning flags remain unchanged.

## Controls and pipeline limitations

| Control | Classification | B13 acceptance |
| --- | --- | --- |
| NCC health check | Evidence-only | Independent, fresh passing report for the frozen cluster and exact NCC version |
| SMTP | Manual configuration | Exact server, port, TLS policy, sender and required authentication read-back |
| Alert email contacts | Manual configuration | Exact approved contact list read-back |
| SNMPv3 | Manual configuration | Exact receiver, port, user and authPriv protocol policy read-back |
| Syslog | Manual configuration | Exact server, port, TLS transport and severity read-back |
| Protected SMTP/SNMP configuration | Independent verification | Trusted observer must establish configured authentication/privacy state; masked strings or review acknowledgements alone are insufficient |
| Collector delivery, alert routing and notification receipt | Controlled UAT | Separate authorized end-to-end tests and external receiver evidence; settings and NCC do not prove delivery |

The legacy mapper produces five placeholders with no executable script for this
artifact. B13 does not add SMTP/SNMP/syslog writes, an NCC command runner or test
notifications. Operators must configure the manual controls through their
approved process. A trusted observer must obtain an actual fresh NCC report and
read actual configuration independently. A successful placeholder job, a receipt,
a `reviewed` checkbox, missing credentials or an unavailable collector cannot
satisfy acceptance. Missing or incomplete proof blocks completion and preserves
quarantine after spent dispatch. Unattended configuration needs separately
implemented, approved and release-validated adapters.

B10's managed deployment credentials retain their revision checks. Manual SMTP
and SNMP secrets are outside that lifecycle: B13 does not lease, rotate or attest
a particular revision of those secrets. Protected-configuration proof establishes
configured authentication/privacy state; successful authentication and delivery
still require the separate controlled UAT described below.

## Frozen artifact

The existing `monitoring` binding (`workflow:pe-monitoring-baseline`) approves the
exact SHA-256 of canonical UTF-8 JSON (sorted keys, compact separators, no trailing
newline), maximum 64 KiB. Duplicate and unknown fields are rejected. Top-level
fields are exactly `ztf_orchestrator`, `target`, `plan`. Metadata and frozen target
shape match [B11](core-v1.md), including B10's desired PE/CVM and retained PC
credential names. Immutable revisions are checked separately by the trusted lease.

`plan` contains `workflow: pe-monitoring-baseline` and exactly these five
operations. Every operation has exactly `id`, `mode`, boolean `reviewed`, `values`.
The four configuration controls require `mode: manual`; NCC requires
`mode: evidence`. Neither an apply override nor a review acknowledgement changes
these classifications.

| Operation | Required `values` |
| --- | --- |
| `smtp` | `server`, integer `port` 1–65535, `security` tls/starttls, `sender`, `authentication_required: true` |
| `alert_email_contacts` | `contacts`: 1–32 unique email addresses |
| `snmpv3` | `username`, `security_level: authPriv`, `auth_protocol: SHA256`, `privacy_protocol: AES128`, `receiver`, integer `port` 1–65535 |
| `syslog` | `server`, integer `port` 1–65535, `protocol: tls`, `severity`: debug/info/notice/warning/error/critical/alert/emergency |
| `ncc_health_check` | Empty object; arbitrary commands are rejected |

These are bounded first-profile contract choices, not claims of universal vendor
support. `RuntimeLease.verify_context` must establish compatibility with the
explicit target versions before consumption. Unsupported protocols/releases
block; do not weaken the policy or invent compatibility. Server/receiver values
are bounded host tokens, not URLs or command text. Secrets, passwords, raw NCC
logs and arbitrary extra settings are not admitted. Synthetic examples live in
`tests/deployment_monitoring_fixtures.py`; they are not operational defaults.

## Admission, evidence and persistence

The B05 dispatcher validates B10/B11/B12 summaries and the monitoring artifact
before consuming B04 authority. Existing independent approval, expiry, revocation,
single-use ordered claims, artifact hashes, scoped credential revisions, runtime
lease, maintenance/legacy approvals and full target fencing remain enforced.
Active credential revisions are rechecked after the handler while the lease is
held. The controller separately requires independent monitoring and fresh B09 PE
formation proof, and repeats validation at the atomic journal commit.

`MonitoringEvidence` binds run, plan, monitoring step input, cluster UUID, active
credential mapping digest, core and network step inputs, learned network UUIDs,
the exact artifact and observed settings. It requires the exact frozen NCC
version, report SHA-256, passing status, protected-configuration verification and
completion/observation times within five minutes and after the reserved attempt.
The trusted observer is responsible for report provenance/completeness, exact
cluster attribution, actual authentication/privacy configuration and release
semantics. A client cannot submit these proof flags through an API.

Sanitized typed metadata is additive to private B06 journal evidence. Root 1.2,
run schema 1.0 and public planning schema stay unchanged; no migration or runtime
dependency is added. Raw reports and secrets are excluded. Contact addresses,
monitoring hosts and usernames are sensitive operational data: existing owner/admin
access applies; do not publish journal exports. Older evidence can be inspected,
but subsequent steps require valid typed monitoring proof. Corrupt stored proof
fails closed.

Install `MonitoringVerifier(observer, pe_probe, dependencies_for_run, other)`
around the existing verifier. The trusted callback returns B10, B11 and B12
summaries for the same run. The observer implements
`observe(intent, graph, run_id, credential_summary, core_summary, network_summary)`
and returns independently collected `MonitoringEvidence`. No live implementation
is supplied here. Observer errors remain sanitized by the controller.

For B08, compose the existing quiescence provider inside Credential, Core,
Network and Monitoring reconcilers, with Formation outermost. Observations occur
under the recovery exclusion lease. Resume requires fresh proof of every previous
verified step and completed uncertain monitoring, fresh NCC evidence after the
challenge, unchanged learned UUIDs, stopped local/remote work, verified inputs,
live approval and a new fence generation. No consumed action is replayed. Partial
state stays quarantined. Terminal release still uses B08's independent safe-release
proof; it does not create monitoring evidence or renew expired execution authority.

## Acceptance and UAT

Local focused tests cover exact typed dispatch, manual/evidence classifications,
strict artifact admission, per-control read-back, NCC/version/time checks,
credential/dependency scope, expiry/revocation, single-use dispatch, fencing,
corrupt journal rejection, complete-only resume and quarantine on uncertain work.
Workflow smoke tests exercise B06 through B13, recovery without handler replay,
and the actual legacy mapper with no monitoring mutation scripts.

Before enabling live use, confirm every hardware/software version and adapter
capability; validate exact release-specific read-back and protected configuration;
capture real passing and failing NCC reports; test credential changes and revoked
approvals; interrupt the controller and prove exclusion, fencing and recovery;
verify owner isolation and redacted failures. Under a separately approved UAT
procedure, generate controlled events and prove SMTP delivery, contact routing,
SNMP authentication/privacy and collector receipt, TLS trust and syslog severity
filtering. Exercise unreachable collectors, wrong secrets and failed health checks.
Do not claim workload readiness, delivery or automated configuration from local
synthetic tests.
