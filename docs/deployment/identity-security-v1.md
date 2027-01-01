# Post-deployment identity and security baseline (B14)

The following [certificate baseline](certificates-v1.md) consumes verified B14
evidence while retaining manual CSR generation and blocked certificate import.

Status: internal strict admission, two-artifact typed dispatch, independent
read-only role/security verification, durable evidence and B06–B13 recovery
integration. Synthetic tests exercise these contracts. No live B14 handler,
identity reader, secret-store adapter or trusted deployment runtime is installed.
Default execution stays disabled. This is not unattended identity configuration,
production hardening certification or vendor support evidence.

The confirmed profile remains classic Foundation VM, exactly three AHV HCI nodes
and an existing Prism Central. All hardware/firmware and software/build versions
remain required inputs. B03's deterministic 16-step graph and planning flags,
B04's authorization ledger and B07's full target scope remain unchanged.

## Control boundaries

| Control | Classification and B14 acceptance |
| --- | --- |
| Preconfigured PE directory and group-to-role mappings | Verify-only; exact LDAPS directory identity, servers and scoped mappings |
| Read-only and cluster administrator roles | Independent login/read/effective-permission checks with distinct versioned probe credentials |
| Authenticated principal without cluster permissions | Authentication must succeed while read/admin authorization is denied; timeout, bad password or unavailable directory is not proof |
| CVM AIDE / AHV AIDE | Manual; verify enabled state independently on each of the three CVMs / AHV hosts |
| High-strength passwords | Manual; verify enabled flag at PE and all six CVM/AHV endpoints |
| SCMA schedule | Manual; verify enabled state and approved interval at PE and all six CVM/AHV endpoints |
| SNMPv3-only | Manual; verify PE policy independently, separate from B13 SNMP receiver configuration |
| Cluster lockdown / SSH access changes | Remain blocked; not admitted even with review acknowledgement |
| PC identity reconfiguration, SAML, new users/groups or role mutations | Outside this first profile; existing PC remains unchanged |

No policy, group, account, AIDE, SCMA, SSH or lockdown writes are added. Manual
controls need approved external preparation; `reviewed` is not completion proof.
The legacy security mapper still produces manual placeholders with no scripts.
The new identity candidate contract is never sent to a generic workflow runner.
Testing administrator permission must use read-only effective-permission evidence,
never an actual privileged mutation. The live reader must verify group membership,
full scoped role mappings (including unexpected grants) and endpoint attribution;
it cannot label a local administrator login as directory-role proof.

## Exact approved artifacts

Both existing bindings are required: `security` (`workflow:pe-security-hardening`)
and `identity` (`candidate:identity.v1`). Each is canonical UTF-8 JSON, maximum
64 KiB, approved by SHA-256. Duplicate/unknown fields, coercions and secrets are
rejected. Use `deployment_intent.canonical_json(value).encode('utf-8')` with no
trailing newline. No public intent-schema change is introduced.

The security artifact has exactly `ztf_orchestrator`, `target`, `plan`. Metadata
and target match [B11](core-v1.md), including B10's active PE/CVM and retained PC
credential names. `plan` has `workflow: pe-security-hardening` and exactly five
operations: `cvm_aide`, `ahv_aide`, `high_strength_passwords`, `scma_schedule`,
`snmpv3_only`. Each has exactly `id`, `mode: manual`, boolean `reviewed`, `values`.
Values are `{enabled: true}` except SCMA, which requires both `enabled: true`
and integer `interval_days` in 1–7. These are bounded profile choices, not vendor
defaults or universal release capabilities; compatibility must be proven by the
trusted runtime before dispatch. Enabled flags do not establish a clean system,
a valid AIDE database, completed scans or compliance certification.

The identity artifact has exactly:

- `contract: deployment-identity-policy.v1`, `mode: verify_only`.
- `target`: the same frozen target plus `prism_central_uuid` from the existing PC.
  This binds context; it authorizes no PC changes.
- `directory`: canonical nonzero `uuid`, bounded host-token `domain`, 1–4 unique
  host-token `servers`, integer `port: 636`, `tls_required: true`. No URLs,
  commands, LDAP filters, plaintext transport or directory bind passwords.
- `role_mappings`: exactly two entries with unique nonzero `group_uuid` and one
  each of the abstract roles `read_only` and `cluster_admin`. The release-specific
  reader must prove their actual effective meaning; no guessed API role names.
- `probe_credentials`: exactly `read_only`, `cluster_admin`, `denied`, each with
  immutable `{name, version}` references. Names are unique and separate from all
  original/current managed deployment account references. Floating versions such
  as latest/current/default/active are rejected. These pre-existing test accounts
  are verified, never created or rotated by B14.

The first profile does not accommodate extra scoped role grants or arbitrary
identity backends. Conflicts require a separately reviewed contract, not a bypass.
Synthetic complete examples are in `tests/deployment_security_fixtures.py`.

## Trusted runtime and independent verification

B05 requires a separately installed `identity_security` callback. It receives an
`IdentitySecurityCommand` with both exact artifact byte strings, dispatch ID and
full execution fence. There is no generic-handler fallback or public submission
endpoint. The existing server bridge does not install this callback. A real
callback must retain administrator/owner-running-job, maintenance, legacy approval,
version, allowlist and runtime controls where applicable; the typed dispatch does
not substitute for them. It must perform only the approved read-only/manual-stage
handling and cannot mutate identity or turn blocked controls into actions.

Admission validates B10/B11/B12/B13 evidence, both artifact digests, frozen target,
active deployment credentials and independent predecessor state. The new
`RuntimeLease.bind_identity_credentials(refs)` must pin the three actual probe
accounts in isolation; their revisions are checked before dispatch and again
after the handler alongside managed deployment revisions. B04 expiry/revocation,
single-use claims and B07 fencing remain enforced. No dependency was added.

`SecurityProbe(store, reader)` independently leases all three actual secrets at
their approved revisions, rejects missing/wrong material or shared principals,
and rechecks all leases after read-back. `store.acquire(name, revision)` follows
the pinned [B09](formation-v1.md) `PECredential` lease/check contract. Reader ports:

- `configuration(binding_id)` returns exact approved security/identity bytes.
- `observe(intent, graph, run_id, credential_summary, core_summary, network_summary,
  monitoring_summary, materials_by_role)` returns independently collected typed
  `SecurityEvidence`, using leased credentials directly. No name re-resolution,
  cached success, arbitrary command runner or mutation is permitted. Verified TLS,
  bounded calls, no redirects/proxies or secret logging, exact endpoint scope and
  release semantics must be implemented and validated in the live reader.

`SecurityVerifier(probe, pe_probe, dependencies_for_run, other)` composes with B13.
The trusted callback supplies B10–B13 summaries for the same run. Verification
requires exact per-control/per-target read-back, exact directory/mapping state,
positive and negative access results, verified directory TLS, management continuity
and fresh independent B09 formation using B10's active PE revision. Evidence binds
run, plan, step input, cluster UUID, active credential digest, B13 input and probe
reference digest. Observation must be within five minutes and after the reserved
attempt; validation repeats at atomic commit. Raw secrets, sessions, permission
responses and authentication logs are excluded from journal evidence.

Private journal metadata gains optional `security` evidence; root 1.2, run 1.0 and
planning schema remain unchanged. Existing owner/admin access applies. Directory
names, group UUIDs, account reference names and topology are sensitive operational
data; do not publish raw journals. Historical missing metadata remains inspectable
but cannot authorize subsequent steps. Corrupt typed evidence fails closed.

## Reconciliation and UAT

Compose `SecurityReconciler(probe, other)` outside Monitoring/Network/Core/Credential
reconcilers and inside the outer Formation reconciler and B08 quiescence lease.
Resume requires live B04 authority, unchanged inputs, fresh read-back of all prior
verified steps and completed B14, valid pinned probe credentials, known target
state, stopped workers/subprocesses/remote work and a renewed fence generation.
No consumed handler is replayed. Partial security state, extra privilege, failed
authentication, stale proof or unknown activity retains quarantine. Terminal
release continues to require B08's independent safe-release proof; it grants no
new execution authority or security acceptance.

Focused tests cover both artifacts, forbidden operations, per-node completeness,
role-denial semantics, credential material/revision races, expiry/revocation,
fencing, single-use/concurrent dispatch, corrupt state and complete-only recovery.
Workflow smoke checks cover B06 through B14, recovery without replay and actual
legacy manual/blocked classifications.

Before enabling live use:

1. Confirm every hardware/software version and release-specific directory, role,
   host-security and permission read-back capability. Unsupported controls block.
2. Prepare approved manual settings and dedicated non-production test identities.
   Prove directory TLS chain/name checks, membership, exact scoped mappings,
   read-only access without admin rights, administrator effective permissions and
   valid authentication with denied cluster access. Use only read-only probes.
3. Prove each CVM/AHV/PE security flag and SCMA interval; separately validate AIDE
   databases/scans, security audit behavior and SNMPv1/v2 exclusion. Confirm PC,
   SSH and lockdown settings were not changed by B14.
4. Exercise wrong secrets/revisions, TLS failures, extra grants, missing hosts,
   failed directory service, expired/revoked approvals and stale fences. Rejected
   admission must launch no handler. Never weaken controls to make UAT pass.
5. Interrupt each boundary and prove exclusion, fresh dependency/credential/PE
   evidence, complete-only resume and safe terminal release without replay.
   Exercise shared PostgreSQL concurrency and appliance restart recovery.

Security review focuses on strict canonical parsing/digests, separation of test
and managed accounts, actual immutable secret leases, least privilege, bounded
private evidence, cooperative fencing and conservative uncertainty. Live reader/
handler correctness and exclusion of unrelated manual/legacy writers remain
material risks. Local synthetic checks do not establish live or production safety.
