# Post-deployment credential lifecycle (B10)

Status: internal typed lifecycle engine, strict approved artifact, independent
evidence, B06 completion, B08 recovery and B09 credential transition support are
implemented and tested with synthetic providers. No live lifecycle mutation
adapter, independent observer or revision-aware secret-store runtime is installed.
No deployment execution endpoint is enabled. This is not live cluster validation.

The confirmed profile remains classic Foundation VM, one three-node AHV HCI
cluster and existing Prism Central. Hardware, firmware and every software/build
version remain required operator inputs. B10 does not select supported releases.
The deterministic B03 graph, historical blocker list and planning-only flags
remain unchanged. This implementation uses its existing `credentials` step and
`credential_lifecycle` configuration binding (`candidate:credential_lifecycle.v1`).

## Approved artifact

The actual artifact bytes must match the binding's SHA-256 before dispatch or
verification. Format is canonical UTF-8 JSON: sorted keys, compact separators,
no trailing newline, duplicate keys or extra fields, maximum 32 KiB.

```json
{
  "contract": "deployment-credential-lifecycle.v1",
  "external_consumers": "none",
  "accounts": {
    "cluster": {
      "mode": "rotate",
      "current": {"name": "cvm-bootstrap", "version": "revision-1"},
      "desired": {"name": "cvm-operational", "version": "revision-2"},
      "ssh_host_keys": {
        "192.0.2.31": "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "192.0.2.32": "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "192.0.2.33": "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      }
    }
  }
}
```

This indented excerpt illustrates fields only: it is deliberately incomplete and
must not be submitted. Actual canonicalization uses
`deployment_intent.canonical_json(artifact).encode('utf-8')`. Pins above are
synthetic; obtain each actual key through an independently trusted channel.

All seven account entries are mandatory:

| Account key | Target from frozen intent | Policy |
| --- | --- | --- |
| `cluster` | All three CVM addresses | Rotate SSH account `nutanix` with pins for every CVM |
| `hypervisor` | All three AHV host addresses | Rotate `root` with pins for every host |
| `pe` | Cluster VIP and learned cluster UUID | Rotate local PE `admin` |
| `pc` | Existing PC IP and UUID | `verify_only`; retain the exact existing reference/revision |
| `bmc:<casefolded-node-serial>` (three entries) | Corresponding node BMC address | Rotate its existing account; supported vendor/firmware required |

Each entry contains exactly `mode`, `current`, `desired`, `ssh_host_keys`.
`current` must match the corresponding B03 reference exactly. Every rotating
account requires a distinct replacement reference name, unique among desired
accounts and different from every current name. Both name and version must be
bounded immutable identifiers; mutable aliases are rejected. Non-SSH accounts
require an empty `ssh_host_keys` object. Passwords, alternate targets, account
renames, optional account omissions and arbitrary scripts are prohibited.

This first profile supports no unrelated external credential consumers. Discover
and inventory consumers during design/preflight; if any exist, stop and extend
the approved contract and locking scope before automation. The artifact's `none`
declaration is not proof of discovery; the trusted observer must verify it.
Cluster IPMI metadata and isolated deployment-runtime credential consumers are
inside this lifecycle and must be synchronized and independently verified.

## Execution, authority and fencing

`DeploymentDispatcher` accepts an optional trusted `credential_lifecycle` handler
and emits only `CredentialLifecycleCommand` for this step. Missing handler or
wrong exact confirmation, `ROTATE DEPLOYMENT CREDENTIALS`, blocks before consuming
dispatch authority. This confirmation is specific to B10 and does not replace
the standalone CVM/iDRAC workflow's confirmation or approval requirements.

B05 still validates the frozen plan, actual artifact bytes, predecessor evidence,
runtime/version/hardware context, full target fence and current credential
revisions. B10 additionally checks all replacement revisions before consuming
the B04 receipt. Dispatch is single use; the command includes the learned
cluster UUID and the already-held trusted runtime lease. No HTTP caller can
provide a handler, runtime lease, secret or credential completion assertion.

`CredentialLifecycleHandler(adapter)` performs:

1. Resolve actual `SecretMaterial(name, revision, username, password)` through
   `RuntimeLease.credential(name, revision)` under the existing lease. Validate
   actual revision, account identity, different replacement password and absence
   of terminal control characters. Usernames must match; this is password rotation.
2. Open the trusted adapter lease and bind the fence. Complete read-only preflight
   for **every** account before any write: platform/version capability, exact
   cluster/PC/node identity, SSH pins, TLS, account permissions and policy.
3. Rotate accounts serially, in sorted account-key order; never rotate existing
   PC. Guard each rotation with current B04 authority, ownership/fencing and both
   old/new revision checks. Verify replacement login after each account operation.
4. Synchronize cluster IPMI metadata and scoped runtime consumers under the same
   guard. Verify synchronization before returning handler success.
5. Independently observe completion with a separate read-only observer. Read PE
   using the approved replacement PE revision via B09, retaining the learned
   cluster UUID and exact three-node formation contract.
6. Commit fresh, complete B10 and B09 evidence atomically with the verified step.
   Later B06 dispatch binds only these verified desired references to its runtime.

Any error after receipt consumption is uncertain, even if it happened before
the first known write. Retain full target quarantine and spent authority. Never
automatically retry, roll back passwords, delete secret revisions, switch to a
mutable reference or accept a job return code as completion.

The provider must enforce guards inside every actual remote mutation, including
subprocesses and metadata/consumer updates. A single preflight check is insufficient.
Cooperative fencing cannot stop unrelated manual writers or implement a vendor
CAS token; exclude/coordinate those writers for live UAT.

## Trusted provider composition

```python
dispatcher = DeploymentDispatcher(
    approvals, runtime, foundation_handler, post_deployment_handler,
    credential_lifecycle=CredentialLifecycleHandler(adapter),
)
verifier = CredentialVerifier(observer, pe_probe, FormationVerifier(pe_probe, other_verifier))
reconciler = FormationReconciler(pe_probe, CredentialReconciler(observer, existing_b08_reconciler))
```

Compose these only in trusted worker code. Existing server bridges do not install
a lifecycle handler. No generic legacy pipeline routing was added.

The adapter's `lease(command, material)` context must hold platform/runtime
exclusion and all actual secret pins. Its methods are:

| Method | Required behavior |
| --- | --- |
| `bind_fence(fence)` | Bind guards at every actual mutation boundary; return exactly `None` |
| `preflight()` | Verify all accounts, identities, versions and existing safeguards read-only; return exactly `None` |
| `check()` | Confirm the lease/exclusion remains valid; return exactly `None` |
| `rotate(account_key)` | One guarded, synchronous account operation; no automatic retries |
| `verify_login(account_key)` | Prove desired credentials authenticate to every intended target; return exactly `True` |
| `synchronize_consumers()` | Guarded update of only the approved scoped consumers and IPMI metadata |
| `verify_consumers()` | Prove completion, including metadata and secret-consumer references; return exactly `True` |

Runtime `verify_context` must reject unsupported adapters/releases before dispatch
and preserve administrator, maintenance, existing workflow approvals, exact
confirmations, TLS, pinned SSH, subprocess isolation and vendor restrictions.
Calling the internal engine is not a replacement for those existing gates.
`bind_credential_revisions(role_to_reference)` must pin the verified active map
and validate actual downstream YAML/global configuration semantics before use.
Never rewrite the frozen intent or dynamically re-resolve old names after admission.

The independent observer implements `observe(intent, graph, run_id)` returning
typed `CredentialEvidence`. It must acquire immutable desired revisions, read
actual target state and prove login, account/default-password policy, consumers
and metadata for all seven entries. Return one `CredentialCheck` per entry with
all four conditions strictly true. For non-applicable metadata, verify that the
contract requires no update; do not invent a successful mutation.
Do not blindly try old credentials as a negative test: account lockout is not
required completion evidence. Retain immutable old secret revisions for audit
and controlled recovery; B10 does not delete them or restore an old password.

The existing `credential_rotation.py` remains limited to its guarded CVM/Dell
iDRAC controlled-UAT workflow and its existing AOS scope. It does not implement
PE or AHV rotation or automatically update Nutanix IPMI metadata. Its success and
manual follow-up acknowledgement **cannot** satisfy this B10 contract. Implement
and validate missing provider operations before installing a live B10 adapter;
do not broaden the existing workflow's scope to make an admission check pass.

## Durable evidence and recovery

`Verification` and `StepReadback` gain optional typed `credentials` evidence;
it is mandatory on newly completed/recovered credential steps and forbidden on
other steps. Credential steps also require B09 formation evidence. Both proofs
must be fresh (five minutes), follow the attempt/recovery challenge, bind the
frozen plan/run/step and retain the discovered UUID.

Run metadata adds a sanitized `credentials` summary inside the step evidence:
approved reference-only artifact, verified account identifiers, observation time
and plan/run/cluster bindings. No passwords, raw responses or transport errors
are journaled. Secret dataclasses exclude username/password from representations.
The B08 recovery history retains bounded step references instead of serializing
typed artifact bytes. Root journal 1.2, B03/B04 schemas and public HTTP schemas
remain unchanged; these are additive evidence fields and stricter completion gates.

After B10 is verified, B05 derives active references from that bound summary and
requires the runtime to pin them. A changed desired revision or corrupt artifact
blocks downstream execution; the frozen intent's bootstrap references stay intact.
B09 accepts alternate PE references only when they match the desired PE reference
in the exact approved lifecycle artifact.
The [B11 core contract](core-v1.md) consumes that verified active map and requires
its own strict artifact, independent settings/health read-back and unchanged UUID.

B08 resume continues to require conclusive worker/child/remote-operation quiescence,
full-scope exclusion, exact challenge/snapshot CAS, live approval and input proof.
`CredentialReconciler` refreshes independent B10 evidence inside that lease;
`FormationReconciler` then uses the approved replacement PE revision to refresh
formation evidence for historical formation and credential steps. The B08 provider
must also understand the approved current/desired inputs when proving full scope.

A completely finished rotation may be recorded as verified without repeating a
mutation. Partial, mixed or unknown credential state cannot resume through this
engine. Keep quarantine for operator-led, separately approved remediation or
evidence-based terminal retirement. `not_started` retry still requires an unspent
B04 dispatch receipt; no observer can unspend a consumed receipt. B08 release
still requires its original independent safe-release proof and is not authorized
by PE reachability or desired-login success alone.

Historical credential steps without B10 evidence remain inspectable, but later
B06 execution blocks until safe independent reconciliation supplies the required
evidence. No fabricated migration, unlock or password reset is performed.

## Required live UAT

1. Confirm hardware/firmware and every required version; validate exact PE v2
   response/version contracts and actual password-policy behavior on that profile.
2. Implement approved adapters for all account types, full-scope observer and
   revision-aware secret store. Confirm least privilege, TLS/IP SAN and SSH pins,
   existing approval/confirmation gates and the absence of external consumers.
3. Prove replacement authentication on every CVM/AHV/BMC, PE cluster identity and
   untouched existing PC. Verify supported IPMI metadata update and isolated runtime
   references before acceptance. A manual follow-up does not satisfy completion.
4. Inject failures before/after each rotation and consumer update, after receipt
   consumption and before journal commit. No case may repeat a consumed mutation,
   activate partial state or expose passwords in logs, command lines or metadata.
5. Test expired/revoked approval, changed revisions, lost fences, stopped workers,
   concurrent recovery and replacement clusters behind the same VIP. Complete-only
   recovery must use the replacement PE credential without another rotation.
6. Validate shared PostgreSQL concurrency, appliance restart/recovery and controlled
   cluster execution. Local mocked tests do not prove any of those environments.

Security review: no new dependencies or secret-bearing public inputs; strict
artifact/digest checks, immutable revision/account validation, sanitized errors,
independent evidence, single-use dispatch and existing target fencing remain
required. Live provider correctness and exclusion of legacy/manual writers are
material residual risks until validated.
