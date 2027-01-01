# Post-deployment certificate baseline (B15)

Status: strict certificate admission, existing typed evidence-stage dispatch,
independent TLS/revocation acceptance, durable evidence and B06–B14 recovery
integration are implemented. Synthetic tests validate the contracts and an actual
isolated Python SSL trust context; endpoint handshakes use test doubles. No live
trust-store/revocation adapter, deployment runtime or certificate observer is
installed. Default execution remains disabled. Local tests are not cluster,
appliance, CA or vendor compatibility evidence.

The profile remains classic Foundation VM, three AHV HCI nodes and an existing
Prism Central. All hardware, firmware, software and build versions remain required
inputs. B03's immutable graph, planning flags and B04's frozen approvals are unchanged.

## Controls and limitations

| Control | B15 treatment |
| --- | --- |
| `validate_certificate` | Evidence-only; independent TLS, fingerprint, SAN, validity and chain-revocation verification |
| `generate_csr` | Remains manual; not admitted as a B15 action |
| `import_certificate` | Remains blocked even with a review acknowledgement |
| CA trust | Explicit immutable reference plus actual public CA bytes and SHA-256; no platform-root fallback |
| PE VIP and three CVM HTTPS endpoints | Verify installed certificates only, each at frozen IP and port 9440 |
| Existing PC HTTPS endpoint | Verify-only at frozen PC IP and port 9440; no PC replacement or reconfiguration |
| Private keys, CSR signing, certificate issuance, renewal and rollover | Outside this first profile; no secret/private-key handling or writes |
| Chain revocation | Mandatory independent fresh authenticated evidence; TLS success alone is insufficient |

The legacy mapper still creates a placeholder without an executable script.
Job success, an approval receipt or a review checkbox cannot prove certificate
acceptance. Unsupported endpoint/release combinations must block in trusted
runtime preflight; do not skip a CVM or downgrade TLS to make the profile pass.

Expected leaf fingerprints and a revisioned trust bundle are required before the
plan is frozen. Newly generated or unexpectedly changed certificates cannot be
automatically learned or added to an existing approval. Required certificate
preparation/installation must occur through the separately approved external
process. Changes to expected inputs require a new frozen plan and approvals;
B08 cannot rewrite them or release old ownership without safe-release evidence.
This validation stage does not make certificate installation unattended.

## Approved artifact

The existing `certificates` binding (`workflow:pe-certificate-baseline`) approves
exact canonical UTF-8 JSON bytes by SHA-256, maximum 64 KiB. Duplicate and unknown
fields, arbitrary commands, paths, private keys and relaxed control modes are
rejected. Canonicalize with `deployment_intent.canonical_json(value).encode('utf-8')`;
no trailing newline. The top level is exactly `ztf_orchestrator`, `target`, `plan`.
Metadata and target match [B11](core-v1.md), including B10's verified active PE/CVM
and retained PC reference names; revisions are checked separately.

`plan` contains `workflow: pe-certificate-baseline` and exactly one operation:
`id: validate_certificate`, `mode: evidence`, boolean `reviewed`, `values`:

- `trust_bundle`: exactly `name`, immutable `version`, lowercase SHA-256 `sha256`.
  Floating latest/current/default/active revisions are rejected.
- `minimum_tls`: exactly `TLSv1.2` or `TLSv1.3`.
- `minimum_validity_days`: explicit integer 30–365. These are bounded contract
  choices, not universal vendor defaults or a complete cryptographic policy.
- `revocation: external_chain_evidence`; disabling revocation is not admitted.
- `endpoints`: exactly five unique entries, covering the frozen PE VIP, all three
  CVM IPs and existing PC IP. Each has exactly `address`, integer `port: 9440`,
  explicit `server_name`, expected lowercase `leaf_sha256` of the leaf DER.

`server_name` is a canonical IP or lowercase bounded DNS name, without URL,
wildcard, path or command text. The reader connects to `address` directly and
uses `server_name` for SNI and hostname verification; it does not resolve a new
connection destination from that name. Require an exact DNS/IP SAN entry;
CN-only and wildcard-only certificates cannot satisfy it. Each endpoint has its
own approved fingerprint; identical PE/CVM certificates are permitted when
explicitly pinned. IP/port scope cannot be expanded by an observer.

Complete synthetic examples are in `tests/deployment_certificate_fixtures.py`.
The included synthetic public CA is test-only; no private key was retained and
no certificate was placed in a machine or user trust store.

## Admission and independent acceptance

B05 validates B10 through B14 summaries and the certificate artifact before
single-use dispatch consumption. `RuntimeLease.certificate_trust(name, revision)`
must return actual immutable `TrustBundle(name, revision, pem)` held under the
runtime lease. Type, revision, digest, bounded PEM and SSL parsing checks happen
before dispatch and again after the handler. Active B10 credential revisions are
also rechecked. Existing administrator/owner, maintenance, legacy approval,
workflow, runtime compatibility, B04 expiry/revocation and full B07 fence guards
remain intact; the existing post-deployment handler is reused. No new execution
endpoint, runtime dependency or generic certificate-import runner is added.

CA material is ASCII certificate-only PEM, 1–128 KiB and at most 16 certificate
blocks. Private keys and arbitrary content are rejected. `SSLContext` is created
without loading platform roots, requires chain and hostname verification, disables
CN fallback and enforces the approved minimum TLS through TLS 1.3. The server
authentication semantics and algorithm support of the actual SSL/runtime build
still require controlled UAT.

`TLSReader(revocation)` performs a TLS handshake only, with a ten-second socket/
handshake timeout and bounded leaf DER. It sends no HTTP request or deployment
credentials and uses no HTTP proxies/redirects. The observed leaf must match its
approved fingerprint before revocation lookup. DNS/IP SANs are normalized and
bounded; unrelated general-name forms are omitted from stored evidence.

The trusted revocation port implements
`check(endpoint, leaf_der, trust_bundle) -> RevocationEvidence`. It must establish
fresh authenticated good status for the leaf and issuing chain, including issuer/
serial attribution, signed status validation and response validity. Do not follow
unreviewed AIA/CRL URLs from certificates or permit arbitrary outbound targets.
Calls must be bounded. Missing, offline, stale, unknown or revoked status blocks;
there is no soft-fail path or default online revocation implementation. Evidence
contains leaf SHA-256, observation time, report SHA-256 and exact `chain_good: true`.

`CertificateProbe(store, reader, configurations, clock)` reacquires exact approved
artifact bytes and leases the trust material through all five observations.
`store.acquire(name, revision)` yields a lease with `.material` and `check()->None`;
the immutable material and revision must remain unchanged. It returns typed
`CertificateEvidence`, bound to run, plan, step input, cluster UUID, active
credential digest, B14 input, exact artifact and trust digest. The probe must run
under the controller/recovery exclusion context; unrelated manual and legacy
writers must also be coordinated.

Acceptance requires every expected endpoint exactly once, approved leaf identity,
an exact SAN, verified chain/hostname, approved TLS version and cipher strength
of at least 128 bits, current validity with the required remaining lifetime, and
fresh good chain-revocation evidence. Observation/revocation checks must be within
five minutes and after the reserved attempt or recovery challenge. Negotiated
cipher bits do not establish certificate public-key strength or compliance; verify
signature algorithms, key sizes, EKU, CA constraints and organizational policy in UAT.

`CertificateVerifier(probe, pe_probe, dependencies_for_run, other)` composes with
B14. Its callback supplies B10/B11/B12/B13/B14 summaries for the same run.
Fresh independent B09 formation proof is mandatory, using B10's approved PE
revision. The B09 reader must already trust the approved server chain; B15 never
rewrites its CA configuration. Validation repeats at atomic journal commit.

Private journal metadata gains optional `certificates` evidence; root 1.2, run
1.0 and public intent schema remain unchanged. Store only approved policy and
bounded TLS/revocation metadata, not PEM, raw DER, keys or full reports. Existing
owner/admin access applies; endpoint names and certificate metadata remain private
operational evidence. Historical proof is inspectable as a point-in-time record,
not an ongoing validity guarantee. Missing typed metadata cannot authorize later
steps; corrupt metadata fails closed. Continuous expiry/renewal monitoring is separate.

## Recovery and UAT

Compose `CertificateReconciler(probe, other)` outside Security/Monitoring/Network/
Core/Credential reconcilers and inside the outer Formation reconciler and B08
quiescence lease. Resume requires complete fresh read-back of all previous steps
and completed uncertain B15, current approved trust bytes/revision, unchanged
fingerprints/inputs, fresh TLS/revocation and PE evidence, stopped local/remote work,
live B04 authority and a new fence generation. No consumed handler is replayed.
Partial or unknown state stays quarantined. Terminal release retains B08's separate
independent safe-release requirements and never creates certificate acceptance or
renews execution authority.

Local focused tests cover strict artifact admission, all endpoints, expiry/SAN/
chain/TLS/revocation failures, trust bytes/revision races, approval/fence failures,
single-use/concurrent dispatch, stored-proof corruption and complete-only resume.
Smoke checks cover B06 through B15, recovery without replay, real isolated SSL
context construction and actual legacy manual/blocked mappings. Socket/handshake
behavior is mocked; no live endpoint has been validated.

Before enabling live use, confirm exact versions and all five supported endpoints;
install and validate the runtime, trust-store and authenticated bounded revocation
ports; prove real chain/SAN/expiry/TLS/fingerprint and revoked/unknown-status failure
cases; validate credential continuity and PE formation under the approved chain;
exercise interrupts, external-writer exclusion, fencing and safe recovery; run
PostgreSQL races and appliance restart/recovery. Demonstrate that CSR/import, PC
reconfiguration and private-key operations remain restricted. Security review covers
strict parsing, actual trust pinning, endpoint confinement, no secret transmission,
bounded private evidence and conservative quarantine; live adapter correctness,
PKI policy and external-writer coordination remain material UAT gaps.

The next [hardware/OOB baseline (B16)](hardware-v1.md) consumes this typed
certificate evidence and preserves its trust, approval and recovery boundaries.
