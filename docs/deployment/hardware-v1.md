# Post-deployment hardware and out-of-band baseline (B16)

Status: strict hardware admission, existing evidence-stage typed dispatch,
independent three-node inventory acceptance, durable system UUID continuity and
B06–B15 complete-only recovery are implemented. Tests use synthetic inventory,
secret/trust leases and a real isolated Python SSL trust context. No live hardware
reader, secret/trust adapter or deployment runtime is installed. Default execution
remains disabled; local tests do not establish appliance or vendor compatibility.

The first profile remains classic Foundation VM, exactly three AHV HCI nodes and
an existing Prism Central. Hardware, firmware, Foundation, AOS, AHV and PC versions
and builds remain required operator inputs. The deterministic graph and its
planning flags are unchanged. This step adds acceptance, not unattended hardware
reconfiguration.

## Control classification and limits

| Control | B16 treatment |
| --- | --- |
| `hardware_inventory_evidence` | Evidence-only: independent BMC and host identity, firmware, active boot policy and health |
| `bmc_credential_rotation` | Remains blocked, including reviewed apply requests; B16 uses B10's verified desired revision |
| `bios_secure_boot_intent` | Remains blocked; read active state without changing BIOS, Secure Boot or boot mode |
| Power, reboot, reset, firmware updates and pending job execution | Not admitted; no write-capable reader or command inputs |
| Host identity | Cross-check serial, system UUID, BMC mapping and active boot state using the B10 SSH host-key pin |
| Existing Prism Central | No hardware access or modification; its retained credential/reference scope is validated transitively |

The legacy workflow mapper still produces an evidence placeholder with no executable
script. A successful job, approval receipt or review acknowledgement cannot satisfy
B16 acceptance. Firmware mismatch, pending changes or unsupported platform/release
must block, not trigger automatic remediation. External changes require their own
approved process and fresh evidence. Changed expected inputs require a new frozen
plan and approvals.

## Approved hardware artifact

The existing `hardware` binding (`workflow:hardware-out-of-band-baseline`) pins exact
canonical UTF-8 JSON bytes by SHA-256, at most 64 KiB. Canonicalize with
`deployment_intent.canonical_json(value).encode('utf-8')`, without a trailing newline.
Duplicate/unknown fields, passwords, paths and commands are rejected. Top-level
metadata and targets match [B11](core-v1.md), including B10 active PE/CVM and retained
PC reference names.

`plan` contains `workflow: hardware-out-of-band-baseline` and exactly one operation:
`id: hardware_inventory_evidence`, `mode: evidence`, boolean `reviewed`, and `values`:

- `adapter_contract: hardware-oob-readback.v1`.
- `trust_bundle`: exactly immutable `name`, `version`, lowercase `sha256`, referring
  to actual approved public CA PEM material. Floating references are rejected.
- `minimum_tls`: `TLSv1.2` or `TLSv1.3`.
- `boot_mode`: `UEFI` or `Legacy` and explicit boolean `secure_boot_required`.
  Secure Boot true requires UEFI. False approves an observed disabled state;
  it does not establish compliance or recommend that state.
- `nodes`: exactly three unique entries matching frozen serial, BMC, host and CVM IPs.
  Each entry contains exactly `serial`, `bmc_ip`, `host_ip`, `cvm_ip`,
  `bmc_credential` (B10 desired `{name, version}`), integer `bmc_https_port: 443`,
  `bmc_server_name`, expected lowercase leaf DER `bmc_certificate_sha256`, and
  `host_ssh_key_sha256` matching B10's hypervisor host pin for that IP.

The server name is an explicit canonical IP or lowercase DNS name, without URL,
path or wildcard. It is used for SNI/hostname verification only; the connection
must use the frozen BMC IP directly. Expected CA material and certificate/SSH pins
must be established before freezing the plan. B16 cannot auto-enroll changed keys.
A complete synthetic fixture is in `tests/deployment_hardware_fixtures.py`.

## Admission, trusted ports and acceptance

B05 validates all B10–B15 typed dependency summaries and exact hardware bytes before
consuming a single-use dispatch claim. `RuntimeLease.certificate_trust(name, revision)`
returns actual `TrustBundle` bytes under the runtime lease. Type, revision, digest,
bounded PEM and SSL parsing checks happen before and after dispatch, alongside
active B10 credential revision checks. Administrator/owner, maintenance, legacy
approval, B04 expiry/revocation and full B07 target fence checks remain enforced.
No execution endpoint, new dependency or generic hardware command runner is added.

`HardwareProbe(secrets, trust_store, reader, configurations, clock)` leases B10's
hypervisor root revision and three BMC revisions together. Secret leases provide
actual `SecretMaterial` plus `check()->None`; trust leases provide actual B15
`TrustBundle` plus `check()->None`. Every lease is checked before observation and
after all three reads, and closes on failures. The trust context uses only approved
CA bytes, requires chain/hostname verification, disables CN fallback and enforces
the approved minimum TLS. No machine trust store is modified.

The trusted release-specific port is:
`read_node(node, bmc_material, host_material, tls_context, policy) -> HardwareNode`.
It must validate BMC chain, exact SAN, frozen IP/port/SNI and approved leaf before
sending credentials; verify the approved SSH host key before host authentication;
and use the supplied material directly. It must use bounded read-only inventory
requests, no redirect/proxy/destination discovery, arbitrary commands, filesystem
paths, power/reset jobs or firmware/BIOS/account writes. Calls must have bounded
timeouts and response sizes. These are required adapter contracts, not a claim
that a live Redfish or SSH adapter already exists. Reader evidence is trusted
backend output, never client-provided proof.

Acceptance requires all three nodes exactly once, cross-matching host/BMC serial
and canonical nonzero unique system UUID, frozen IP mapping, exact vendor/model and
all approved BIOS/BMC/NIC/storage firmware versions, matching active BMC/host boot
mode and Secure Boot state, power `On`, health `OK`, no pending changes, approved
BMC leaf/SSH pins, verified TLS and successful BMC/host authentication. Individual
and aggregate observations must be fresh within five minutes and after the attempt
or recovery challenge. Health vocabulary and firmware normalization must be proven
for the exact platform in UAT; a guessed mapping cannot authorize acceptance.

Typed evidence binds run, plan, step input, formed cluster UUID, active B10 reference
digest, B15 input, approved trust digest and exact artifact. `HardwareVerifier`
composes outside B15 and requires fresh independent B09 PE formation using B10's
active PE credential. Validation repeats at atomic commit. Store only approved
policy and bounded inventory metadata, never passwords, PEM or raw responses.

Private journal metadata adds optional `hardware` evidence and `formedHardwareIds`
(serial to system UUID); root 1.2, run 1.0 and public intent stay unchanged. First
verified bind learns hardware UUIDs; subsequent evidence must preserve them.
Stored UUID maps cannot be missing, null or silently reconstructed. Historical
records with neither hardware proof nor map remain inspectable but cannot authorize
later steps. Corrupt proof or identity metadata fails closed.

## Recovery and controlled UAT

Compose `HardwareReconciler` outside Certificate/Security/Monitoring/Network/Core/
Credential reconcilers, inside the outer Formation reconciler and B08 quiescence
lease. Resume refreshes complete prior proofs and completed uncertain B16, requires
unchanged approved inputs/revisions/pins and learned UUIDs, fresh node and PE proof,
stopped local/remote work, live B04 authority and a new fence generation. Consumed
handlers are never replayed. Partial or unknown state stays quarantined. Terminal
retirement/release retains B08's separate independent safe-release requirements;
it does not manufacture hardware acceptance or erase spent authority.

Controlled UAT must establish:

1. Exact supported hardware/firmware and Foundation/AOS/AHV/PC builds, BMC API
   capabilities, host read-only inventory commands and response normalization.
2. Three-node positive acceptance; changed serial, UUID, IP, firmware, active boot
   state, pending BIOS/firmware jobs, health and power each reject.
3. Pinned TLS chain/SAN/leaf and SSH identity before authentication, denied/old
   credentials, secret and trust revision races, lease closure, timeouts and bounded
   responses; packet/adapter evidence confirms no writes or secret logging.
4. Owner/admin, maintenance, approval expiry/revocation, replay and overlapping-target
   rejection through the actual runtime; interrupted work remains fenced.
5. Complete-only recovery under proved quiescence, no duplicate dispatch, unchanged
   learned system UUIDs, B15 certificate drift rejection and safe terminal release.
6. Journal/API redaction and existing appliance integration; PostgreSQL concurrency
   when that backend is used.

These live adapters, controlled-lab UAT and later deployment stages remain separate
work. Synthetic passing tests do not make this a fully unattended deployment.

The next [PC registration step (B17)](registration-v1.md) consumes this typed
hardware evidence and preserves hardware UUID continuity during recovery.
