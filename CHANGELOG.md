# Native deployment work in progress

- Added typed evidence-only workload standards after B18, with exact approved
  reference-VM identity, sizing, boot, tools, placement and category verification,
  frozen approvals, trust/revision guards and fenced complete-only recovery.
  VM writes remain outside the contract; no live workload reader is installed.
- Added typed evidence-only lifecycle readiness with approved immutable compatibility
  bytes, fresh inventory/NCC/precheck verification and B06-B17 complete-only recovery.
  Existing approval, fence and revision guards remain; job refresh, upgrades, firmware,
  download and reboot actions are not admitted. Live readiness ports are uninstalled.
- Added strict existing-PC registration admission, fresh two-sided conflict
  preflight, independent PE/PC inventory verification and B06-B16 complete-only
  recovery. Matching registration avoids duplicate writes; foreign/partial state
  blocks. Approval, fence and revision guards remain; live readers are uninstalled.
- Added strict hardware/OOB evidence admission, pinned BMC/host trust and credential
  revisions, independent three-node firmware/boot/health verification, durable
  system UUID continuity and B06–B15 complete-only recovery. BMC rotation and
  BIOS/Secure Boot writes remain blocked; no live hardware reader is installed.
- Added strict certificate baseline admission, immutable CA/leaf pinning,
  independent five-endpoint TLS/validity/SAN/revocation evidence and B06–B14
  complete-only recovery. CSR remains manual and import remains blocked;
  approval, fencing and credential revision guards stay enforced, with no live
  trust/revocation/runtime providers installed.
- Added strict identity/security baseline admission, dedicated two-artifact typed
  dispatch, pinned role-probe credentials, independent access/security evidence
  and B06–B13 complete-only recovery. Manual controls and blocked lockdown/SSH
  changes remain restricted; no live handler or identity reader is installed.
- Added strict monitoring baseline admission, independent settings/NCC acceptance,
  durable B10/B11/B12 scope continuity and B06/B08/B09 recovery without replay.
  SMTP, contacts, SNMPv3 and syslog remain manual; NCC remains evidence-only.
  Approval, fencing and revision checks stay enforced; live observers remain gated.
- Added strict network baseline admission, read-only host attachment preflight,
  independent managed-VLAN/host read-back, durable network UUID continuity and
  B06/B08/B09/B10/B11 complete-only recovery. Existing approvals, fencing and
  revision gates remain intact; LACP/IPAM/host reconfiguration remain excluded.
- Added strict post-deployment core baseline admission and independent DNS/NTP,
  HA, Pulse, EULA, health and managed-container evidence, with B06/B08/B09/B10
  scope/revision continuity and complete-only recovery without script replay.
  Existing workflow safeguards remain intact; live core observers remain gated.
- Added the internal post-deployment credential lifecycle step with digest-bound
  replacement references, single-use typed dispatch, pinned account/revision checks,
  independent completion evidence and B06/B08/B09 credential continuity. Partial
  rotation remains quarantined without replay; live lifecycle adapters remain gated.
- Added independent three-node AHV Prism Element formation read-back, pinned PE
  credential revisions, durable discovered cluster UUID continuity and fresh
  B06/B08 formation evidence. Strict GET/TLS/response checks preserve approvals,
  fencing and quarantine; live providers and release-specific UAT remain gated.
- Added evidence-bound deployment reconciliation, verified/unspent-only resume,
  fresh fencing and terminal retirement with atomic quarantined-target release.
  Administrator recovery requests use a trusted backend provider, never client
  proofs; live observers remain uninstalled. Journal root upgrades to 1.2 while
  B04 consumed authority and existing workflow safeguards remain intact.
- Added durable target locking and monotonic fencing for deployment-controller
  runs, with atomic target/attempt reservation, endpoint/serial conflict checks,
  guarded typed dispatch and completion, and conservative quarantine on uncertain
  work. Target ownership extends the journal; live providers and safe reconciliation
  remain gated, with no automatic takeover or arbitrary unlock API.
- Added internal typed Foundation VM/post-deployment dispatch with exact artifact
  digest and credential revision checks, B04 single-use dispatch consumption and
  existing handler safeguards. Live runtime providers remain uninstalled.
- Added durable serial deployment state, verified predecessor gates, attempt
  ownership, conservative restart/failure handling and administrator-owned run
  metadata/stop APIs. Live execution, target fencing and reconciliation remain
  gated; no existing pipeline restriction is relaxed.
- Added frozen deployment-plan approval records with independent administrator
  review, exact plan/step binding, expiry/revocation checks and transactional
  single-use run/step claims. New authorization APIs remain execution-disabled
  and retain existing workflow/pipeline safeguards.
- Added a read-only versioned deployment intent and deterministic graph contract
  for classic Foundation VM, one three-node AHV HCI cluster and existing Prism
  Central, with required version inputs, configuration/target digests, closed
  graph validation and explicit execution-disabled boundaries.
