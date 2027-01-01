# Independent cluster formation verification (B09)

Status: implemented and tested with synthetic Prism responses and durable local
controller/recovery journals. No live credential provider, deployment worker or
reconciliation observer is installed. This is not physical-cluster, appliance,
vendor-support or production-readiness evidence. Hardware and all software/build
versions remain mandatory operator inputs in the frozen B03 intent.

## Scope and admission

`deployment_formation.py` implements the `pe-v2-three-node-ahv-1` contract for
`AHV-HCI-FVM-01`: classic Foundation VM, exactly three HCI AHV nodes and an existing
Prism Central. It independently reads PE after `create_cluster` and again at
`verify_formation`. Foundation progress, a successful job, TCP reachability, a
cluster name alone and an authorization receipt cannot complete these steps.

The read sequence is GET cluster / GET hosts / GET cluster against the **frozen
cluster VIP** on HTTPS port 9440, under `/PrismGateway/services/rest/v2.0/`.
Cluster UUID, name, VIP, node count and AOS version must agree across the two
cluster reads. Membership is order independent and requires:

| Evidence | Required comparison |
| --- | --- |
| Cluster | Nonzero canonical UUID; exact name, VIP and AOS `version`; integer `num_nodes` = 3 |
| Inventory | Exactly three `entities`; integer `metadata.total_entities` = 3 |
| Identity | Unique nonzero host UUIDs and serials; each `cluster_uuid` equals the observed cluster UUID |
| Addresses | Exact serial-to-`hypervisor_address`, `service_vmexternal_ip`, `ipmi_address` mapping to intended host, CVM and BMC IPv4 addresses |
| AHV/HCI | `host_type` = `HYPER_CONVERGED`; `hypervisor_type` = `kKvm`; `hypervisor_full_name` = `Nutanix ` plus the exact required AHV version |
| Formation condition | Every node explicitly reports boolean `is_degraded` = false |

The host request uses `hosts/?count=4&offset=0` to detect excess membership,
and requires the total count to prove enumeration completeness. Missing fields,
unsupported shapes, redirects, HTTP errors, bad JSON, duplicate keys, extra or
missing nodes, degraded nodes and version mismatches fail closed. There is no
automatic polling, version inference, fallback to Foundation or fuzzy matching.

This is a deliberately narrow PE v2 response contract, informed by the official
[Prism Element v2 API reference](https://www.nutanix.dev/api_reference/apis/prism_v2.html).
The exact target release must be confirmed in UAT, including its host paging
metadata and AOS/AHV version strings. The API reference describes strings, not
cross-release guarantees of their formatting. A release returning a build label
instead of the frozen version is **blocked** until a reviewed, explicit version
adapter is supplied; never silently strip build identifiers or accept a prefix.
Fixtures are synthetic contract examples, not captured vendor responses.

Two bracketing cluster reads reduce inconsistent observations; they are not an
atomic snapshot or proof of long-term service health. `is_degraded=false` is a
bounded formation condition, not NCC, fault tolerance, service-by-service health,
Prism Central registration, acceptance, workload or recovery certification.
Those independent controls remain required later in the execution graph.

## Trusted runtime integration

Use `PrismFormationProbe(credentials, reader=None, clock=None)`, then compose:

```python
verifier = FormationVerifier(probe, other_control_verifier)
reconciler = FormationReconciler(probe, existing_b08_reconciler)
controller = DeploymentController(
    storage, directory, approvals,
    dispatcher_factory=existing_b05_factory,
    verifier=verifier, reconciler=reconciler,
)
```

Imports are from `deployment_formation` and `deployment_controller`. Composition
does not install a worker, enable a server endpoint for execution or authorize a
deployment. Providers must be selected by trusted runtime composition, never
by HTTP requests, pipeline YAML or credential names in mutable `global.yml`.

The credential provider must implement `acquire(name, revision)` as a context
manager. Its lease holds an immutable `PECredential(name, revision, username,
password)` in `lease.credential` and `check()` returns exactly `None` while its
revision remains valid and pinned. Both name and revision must match the frozen
intent's `credentials.pe` reference. Pin the actual consumed secret through all
three reads; never merely report a revision while looking up another secret.
Credential rotation following creation requires a separate approved lifecycle
contract; this verifier does not guess a newer credential revision.
The [B10 lifecycle extension](credentials-v1.md) now permits the exact desired PE
reference only with its approved artifact. Credential-step completion and B08
resume still require independent lifecycle evidence and unchanged cluster UUID.

The built-in reader verifies certificate chain and IP hostname, uses the system
trust store or a trusted server-configured CA file, disables environment proxies
and redirects, permits only the two fixed GET paths, bounds each response to
1 MiB and uses a 10-second socket timeout. There is no TLS bypass option. The VIP
certificate must contain the correct IP SAN. Socket timeouts are not a whole-run
deadline; response freshness is checked before completion. Bounded execution
scheduling remains a runtime responsibility. Raw responses and credentials are
not persisted or included in error text. Only a SHA-256 observation digest,
contract, timestamp, scope digest and discovered UUID are retained. Credentials
are excluded from dataclass representations.

## Durable completion and B08 recovery

`Verification` and `StepReadback` gain an optional typed `FormationEvidence`.
It is **required** when newly completing or recovering `create_cluster` and
`verify_formation`, and forbidden on other steps. Evidence must match the frozen
scope, be no older than five minutes, and follow the current reserved attempt
or recovery challenge. B06 revalidates freshness and UUID when committing.

The first successful formation observation atomically binds `formedClusterUuid`
in the run journal alongside the step evidence. Subsequent formation and resume
read-backs must retain it, even if a replacement cluster uses the same VIP,
name and node addresses. Corrupt or inconsistent stored UUID evidence is rejected
on read. Journal root 1.2, B03 planning flags, B04 contracts and HTTP schemas are
unchanged; formation fields are additive run/evidence metadata. Old journals can
still be inspected. Post-deployment advance without a learned cluster identity
is blocked: reconcile historical formation through B08 rather than fabricate
evidence or rewrite the frozen intent.

Successful typed dispatch followed by a failed PE observation is uncertain,
retains consumed B04 authority and quarantines the entire target set. A failed
read-only `verify_formation` attempt is blocked with locks retained. No retry
replays a consumed Foundation operation. Normal B06 owner/fence checks surround
the verifier; live approval is required before completing the step.

`FormationReconciler` reads PE inside the existing B08 inspection/exclusion lease
and supplies fresh formation read-backs for all required formation steps. It
does **not** supply worker/process/remote-operation quiescence, artifact and
credential input proof, evidence for other controls, `not_started`, or safe
release. Every existing B08 condition, challenge/snapshot CAS, approval gate,
dispatch receipt and fencing rule still applies. PE success alone cannot release
quarantine. Release/retirement remains the existing full-scope B08 provider's
responsibility and must include the learned cluster identity in its scope checks.

## Focused UAT gates before installing a live provider

1. Confirm exact hardware/firmware, Foundation, AOS, AHV, PC, NCC, LCM and runtime
   versions; retain sanitized PE contract captures for the approved versions.
2. Confirm verified TLS to the cluster VIP, IP SAN/trust chain, least-privilege PE
   GET permissions and immutable secret revision leases. Wrong CA, authentication
   failure and rotation/revocation during read must block without secret exposure.
3. Create an approved isolated three-node cluster; prove exact identity, serials,
   all three IP mappings, HCI/AHV type and version fields and non-degraded nodes.
   Deliberately mismatched profiles must remain uncertain/blocked and retain locks.
4. Interrupt after Foundation submission; conclusively stop old workers, children
   and remote operations under B08 exclusion. Resume from independent PE evidence
   without a second imaging request; retain the discovered UUID and rotate fencing.
5. Test wrong UUID behind the same VIP, approval expiry/revocation, stale proof,
   stale workers, stopped runs and concurrent recovery. No case may advance,
   dispatch or release ownership from PE reachability alone.
6. Validate against the intended shared PostgreSQL backend and appliance restart
   environment; local FileStorage and mocked API tests do not establish either.

Existing legacy pipelines/manual writers are outside B06's journal and must be
coordinated or excluded for live UAT. Fencing remains cooperative application
fencing, not a vendor-side atomic token. No runtime dependencies were added.
