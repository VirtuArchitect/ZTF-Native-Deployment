"""B05 internal typed dispatch. No public submission API or default live runtime.

The runtime port is trusted application code, never client-supplied evidence.
It must hold target/runtime/credential leases until the synchronous handler
returns. Mutable global.yml is NOT an implementation of this port.
"""
from __future__ import annotations

from contextlib import AbstractContextManager
from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import uuid
from deployment_approvals import _iso
from typing import BinaryIO, Callable, Protocol

from deployment_approvals import DeploymentApprovalService, ApprovalError
import deployment_intent as plans
import deployment_credentials as credentials
import deployment_core as core
import deployment_network as network
import deployment_monitoring as monitoring
import deployment_security as security
import deployment_certificates as certificates
import deployment_hardware as hardware
import deployment_registration as registration
import deployment_lifecycle as lifecycle
import deployment_workload as workload
from deployment_locks import ExecutionFence, resources_for


class DispatchError(ValueError):
    """Safe diagnostic; do not attach artifact/provider/credential contents."""


@dataclass(frozen=True)
class FoundationVMCommand:
    step_id: str
    configuration: bytes = field(repr=False)
    dispatch_id: str
    confirmation: str
    fence: ExecutionFence


@dataclass(frozen=True)
class PostDeploymentCommand:
    step_id: str
    workflow: str
    configuration: bytes = field(repr=False)
    dispatch_id: str
    fence: ExecutionFence


@dataclass(frozen=True)
class CredentialLifecycleCommand:
    step_id: str
    configuration: bytes = field(repr=False)
    dispatch_id: str
    fence: ExecutionFence
    run_id: str
    cluster_uuid: str
    intent: dict = field(repr=False)
    graph: dict = field(repr=False)
    runtime_lease: object = field(repr=False)


@dataclass(frozen=True)
class IdentitySecurityCommand:
    step_id: str
    configuration: bytes = field(repr=False)
    identity_configuration: bytes = field(repr=False)
    dispatch_id: str
    fence: ExecutionFence


@dataclass(frozen=True)
class LifecycleReadinessCommand:
    step_id: str
    configuration: bytes = field(repr=False)
    dispatch_id: str
    fence: ExecutionFence


@dataclass(frozen=True)
class WorkloadStandardsCommand:
    step_id: str
    configuration: bytes = field(repr=False)
    dispatch_id: str
    fence: ExecutionFence


class RuntimeLease(Protocol):
    def lifecycle_compatibility(self, name: str, revision: str) -> lifecycle.CompatibilityBundle:
        """Return actual immutable approved offline compatibility bytes under this lease."""
        ...

    def verify_pc_registration(self, intent: dict, graph: dict, run_id: str, dependencies: tuple,
                               challenge_id: str) -> registration.RegistrationEvidence:
        """Fresh two-sided readback under bound fence; hold exclusion to mutation.

        Use RegistrationProbe with pinned PE/PC secrets and B15 TLS material.
        Prove absence on both sides or complete matching registration; reject
        conflicts, incomplete pagination, pending tasks and foreign PC ownership.
        """
        ...

    def certificate_trust(self, name: str, revision: str) -> certificates.TrustBundle:
        """Return actual immutable CA bytes under this lease, never an OS-store label."""
        ...
    def bind_identity_credentials(self, references: dict[str, dict]) -> None:
        """Pin immutable read-only role-probe accounts; never change accounts.

        Scope the three probe identities to this lease and the approved PE.
        Observers must independently lease/recheck the same revisions during
        access read-back. Never use a denied probe's login failure as deny proof.
        """
        ...
    def verify_network_attachment(self, config: dict, cluster_uuid: str) -> None:
        """Read-only B12 preflight: prove legacy default switch/bridge, MTU,
        host uplinks/bond, supported versions and collision-free requested VLANs.
        Hold exclusion through dispatch; never change host networking here.
        """
        ...
    def bind_fence(self, fence: ExecutionFence) -> None:
        """Bind the ownership guard to every actual remote mutation boundary."""
        ...
    def configuration(self, binding_id: str) -> bytes: ...
    def image(self, image_id: str) -> AbstractContextManager[BinaryIO]: ...
    def credential_revision(self, name: str) -> str: ...
    def credential(self, name: str, revision: str) -> credentials.SecretMaterial:
        """B10 only: return the actual immutable secret used by the adapter."""
        ...
    def bind_credential_revisions(self, references: dict[str, dict]) -> None:
        """Pin B10's verified active revisions and isolate downstream consumers.

        Never rewrite the frozen intent or name-resolve the old global config.
        verify_context must validate configuration credential semantics against
        this approved role-to-reference mapping before any handler consumes it.
        """
        ...
    def verify_context(self, intent: dict, step: dict, configurations: dict[str, bytes]) -> None:
        """Raise unless runtime versions/builds/hardware, scope and safeguards match.

        Validate handler YAML targets, operation scope, image selection and
        credential references against intent. Hold immutable credentials AND
        image handles actually used by the legacy handler, isolated ZTF global
        config and target locks. No name-only re-resolution after admission.
        """
        ...

    def verified_dependency(self, step_id: str, input_sha256: str) -> bool:
        """Check trusted run-scoped independent verification, not job success."""
        ...


class DeploymentRuntime(Protocol):
    def lease(self, approval_id: str, run_id: str) -> AbstractContextManager[RuntimeLease]: ...


# Existing workflow contracts; B14 uses a separate verify-only typed port.
POST_BINDINGS = {
    'core_baseline': 'core', 'network_baseline': 'network',
    'monitoring': 'monitoring', 'certificates': 'certificates',
    'hardware_oob': 'hardware', 'pc_registration': 'registration',
    'identity_security': 'security',
}


class DeploymentDispatcher:
    def __init__(self, approvals: DeploymentApprovalService, runtime: DeploymentRuntime | None,
                 foundation: Callable[[FoundationVMCommand], object],
                 post_deployment: Callable[[PostDeploymentCommand], object],
                 credential_lifecycle: Callable[[CredentialLifecycleCommand], object] | None = None,
                 identity_security: Callable[[IdentitySecurityCommand], object] | None = None,
                 lifecycle_readiness: Callable[[LifecycleReadinessCommand], object] | None = None,
                 workload_standards: Callable[[WorkloadStandardsCommand], object] | None = None):
        self.approvals = approvals
        self.runtime = runtime
        self.foundation = foundation
        self.post_deployment = post_deployment
        self.credential_lifecycle = credential_lifecycle
        self.identity_security = identity_security
        self.lifecycle_readiness = lifecycle_readiness
        self.workload_standards = workload_standards

    def dispatch(self, approval_id: str, run_id: str, step_id: str,
                 receipt_id: str, intent: dict, graph: dict, actor: dict, *, confirmation: str = '',
                 before_dispatch: Callable[[], None] | None = None, fence: ExecutionFence | None = None,
                 credential_evidence: dict | None = None, cluster_uuid: str | None = None,
                 core_evidence: dict | None = None, network_evidence: dict | None = None,
                 monitoring_evidence: dict | None = None, security_evidence: dict | None = None,
                 certificate_evidence: dict | None = None, hardware_evidence: dict | None = None, registration_evidence: dict | None = None, lifecycle_evidence: dict | None = None):
        """One synchronous attempt under a trusted runtime lease; never enqueue.

        A copied planning graph remains non-executable. Admission is separate
        and does not reinterpret B04 predecessor claims as verified outcomes.
        """
        intent, graph, actor = deepcopy(intent), deepcopy(graph), deepcopy(actor)
        self.approvals.dispatch_claim(approval_id, intent, graph, run_id, step_id,
                                      receipt_id, actor, consume=False)
        step = next(s for s in graph['steps'] if s['id'] == step_id)
        if step['applicability'] != 'required':
            raise DispatchError('Excluded controls require separate acceptance evidence')
        if step_id not in {'create_cluster', 'credentials', 'lifecycle_readiness', 'workload_standards'} and step_id not in POST_BINDINGS:
            raise DispatchError('No executable handler for this step contract')
        if step_id == 'credentials' and self.credential_lifecycle is None:
            raise DispatchError('No executable handler for credential lifecycle is installed')
        if step_id == 'identity_security' and self.identity_security is None:
            raise DispatchError('No trusted identity/security handler is installed')
        if step_id == 'lifecycle_readiness' and self.lifecycle_readiness is None:
            raise DispatchError('No trusted lifecycle readiness handler is installed')
        if step_id == 'workload_standards' and self.workload_standards is None:
            raise DispatchError('No trusted workload standards handler is installed')
        if step_id == 'credentials' and confirmation != credentials.CONFIRMATION:
            raise DispatchError('Exact credential rotation confirmation is required')
        if credential_evidence is not None and step_id not in POST_BINDINGS and step_id not in {'lifecycle_readiness', 'workload_standards'}:
            raise DispatchError('Active credential transitions are only valid after lifecycle completion')
        if step_id == 'create_cluster' and confirmation != 'DEPLOY FOUNDATION VM':
            raise DispatchError('Exact Foundation VM destructive confirmation is required')
        if self.runtime is None:
            raise DispatchError('Trusted deployment runtime is not installed')
        if (type(fence) is not ExecutionFence or fence.run_id != run_id or
                fence.plan_id != graph['plan_id'] or type(fence.generation) is not int or fence.generation < 1 or
                fence.resources != tuple(resources_for(intent, graph))):
            raise DispatchError('Bound deployment target fence is required')
        bindings = {b['id']: b for b in intent['configuration_bindings']}
        # Provider failures must not leak YAML, secrets, paths or exception text.
        try:
            with self.runtime.lease(approval_id, run_id) as lease:
                fence.check()
                if lease.bind_fence(fence) is not None:
                    raise DispatchError('Runtime does not support target fencing')
                for dep in step['depends_on']:
                    dependency = next(s for s in graph['steps'] if s['id'] == dep)
                    if lease.verified_dependency(dep, dependency['input_sha256']) is not True:
                        raise DispatchError('Verified predecessor evidence is required')
                configurations = {}
                for key in step['configuration_bindings']:
                    data = lease.configuration(key)
                    if type(data) is not bytes or len(data) > plans.MAX_BYTES:
                        raise DispatchError('Configuration artifact must be bounded immutable bytes')
                    if hashlib.sha256(data).hexdigest() != bindings[key]['sha256']:
                        raise DispatchError('Configuration artifact digest mismatch')
                    data.decode('utf-8')
                    configurations[key] = data
                # Verify actual image bytes, not a caller-provided digest string.
                if step_id == 'create_cluster':
                    for key, image in intent['images'].items():
                        digest = hashlib.sha256()
                        with lease.image(key) as stream:
                            while chunk := stream.read(1024 * 1024):
                                digest.update(chunk)
                        if digest.hexdigest() != image['sha256']:
                            raise DispatchError('Image artifact digest mismatch')
                refs = list(intent['credentials'].values()) + [
                    n['bmc_credential'] for n in intent['targets']['cluster']['nodes']]
                if step_id == 'credentials':
                    if not cluster_uuid:
                        raise DispatchError('Verified cluster identity is required for credentials')
                    artifact = credentials.parse_artifact(configurations['credential_lifecycle'], intent, graph)
                    refs += [a['desired'] for a in artifact['accounts'].values()]
                elif credential_evidence is not None:
                    active = credentials.desired_refs(deepcopy(credential_evidence), intent, graph, run_id, cluster_uuid)
                    if lease.bind_credential_revisions(deepcopy(active)) is not None:
                        raise DispatchError('Runtime did not bind verified credential transitions')
                    refs = list(active.values())
                for ref in refs:
                    if lease.credential_revision(ref['name']) != ref['version']:
                        raise DispatchError('Credential revision mismatch')
                if step_id == 'identity_security':
                    monitoring.validate_evidence(monitoring.from_summary(monitoring_evidence), intent, graph, run_id,
                        cluster_uuid, credential_evidence, core_evidence, network_evidence)
                    _, identity = security.parse_artifacts(configurations['security'], configurations['identity'],
                        intent, graph, credential_evidence, run_id, cluster_uuid)
                    if lease.bind_identity_credentials(deepcopy(identity['probe_credentials'])) is not None:
                        raise DispatchError('Runtime did not bind identity probe credentials')
                    refs += list(identity['probe_credentials'].values())
                    for ref in identity['probe_credentials'].values():
                        if lease.credential_revision(ref['name']) != ref['version']:
                            raise DispatchError('Identity credential revision mismatch')
                if step_id == 'core_baseline':
                    core.parse_artifact(configurations['core'], intent, graph, credential_evidence, run_id, cluster_uuid)
                if step_id == 'certificates':
                    security.validate_evidence(security.from_summary(security_evidence), intent, graph, run_id,
                        cluster_uuid, credential_evidence, core_evidence, network_evidence, monitoring_evidence)
                    policy = certificates.policy_for(certificates.parse_artifact(configurations['certificates'], intent, graph,
                        credential_evidence, run_id, cluster_uuid))
                    trust_ref = policy['trust_bundle']
                    certificates.validate_trust(lease.certificate_trust(trust_ref['name'], trust_ref['version']), trust_ref, policy['minimum_tls'])
                if step_id == 'hardware_oob':
                    certificates.validate_evidence(certificates.from_summary(certificate_evidence), intent, graph, run_id,
                        cluster_uuid, credential_evidence, core_evidence, network_evidence, monitoring_evidence, security_evidence)
                    policy = hardware.policy_for(hardware.parse_artifact(configurations['hardware'], intent, graph,
                        credential_evidence, run_id, cluster_uuid))
                    trust_ref = policy['trust_bundle']
                    certificates.validate_trust(lease.certificate_trust(trust_ref['name'], trust_ref['version']), trust_ref, policy['minimum_tls'])
                if step_id == 'pc_registration':
                    dependencies = (credential_evidence, core_evidence, network_evidence, monitoring_evidence,
                                    security_evidence, certificate_evidence, hardware_evidence)
                    hardware.validate_evidence(hardware.from_summary(hardware_evidence), intent, graph, run_id,
                        cluster_uuid, *dependencies[:-1])
                    policy = registration.policy_for(registration.parse_artifact(configurations['registration'], intent, graph,
                        credential_evidence, certificate_evidence, run_id, cluster_uuid))
                    trust_ref = policy['trust_bundle']
                    certificates.validate_trust(lease.certificate_trust(trust_ref['name'], trust_ref['version']), trust_ref, policy['minimum_tls'])
                    challenge = str(uuid.uuid4())
                    started = self.approvals.clock()
                    preflight = lease.verify_pc_registration(deepcopy(intent), deepcopy(graph), run_id, deepcopy(dependencies), challenge)
                    registration.validate_evidence(preflight, intent, graph, run_id, cluster_uuid, *dependencies,
                        now=self.approvals.clock(), since=_iso(started), admission=True, challenge_id=challenge)
                if step_id == 'lifecycle_readiness':
                    dependencies = (credential_evidence, core_evidence, network_evidence, monitoring_evidence,
                                    security_evidence, certificate_evidence, hardware_evidence, registration_evidence)
                    registration.validate_evidence(registration.from_summary(registration_evidence), intent, graph, run_id,
                        cluster_uuid, *dependencies[:-1])
                    policy = lifecycle.policy_for(lifecycle.parse_artifact(configurations['lifecycle'], intent, graph,
                        credential_evidence, certificate_evidence, run_id, cluster_uuid))
                    trust_ref = policy['trust_bundle']
                    compatibility_ref = policy['compatibility']
                    certificates.validate_trust(lease.certificate_trust(trust_ref['name'], trust_ref['version']), trust_ref, policy['minimum_tls'])
                    lifecycle.validate_compatibility(lease.lifecycle_compatibility(compatibility_ref['name'], compatibility_ref['version']),
                        compatibility_ref, intent, self.approvals.clock())
                if step_id == 'workload_standards':
                    dependencies = (credential_evidence, core_evidence, network_evidence, monitoring_evidence,
                                    security_evidence, certificate_evidence, hardware_evidence, registration_evidence, lifecycle_evidence)
                    lifecycle.validate_evidence(lifecycle.from_summary(lifecycle_evidence), intent, graph, run_id,
                        cluster_uuid, *dependencies[:-1])
                    policy = workload.policy_for(workload.parse_artifact(configurations['workload'], intent, graph,
                        credential_evidence, certificate_evidence, run_id, cluster_uuid))
                    trust_ref = policy['trust_bundle']
                    compatibility_ref = policy['compatibility']
                    certificates.validate_trust(lease.certificate_trust(trust_ref['name'], trust_ref['version']), trust_ref, policy['minimum_tls'])
                    lifecycle.validate_compatibility(lease.lifecycle_compatibility(compatibility_ref['name'], compatibility_ref['version']),
                        compatibility_ref, intent, self.approvals.clock())
                    workload.validate_policy_dependencies(policy, network_evidence, lifecycle_evidence)
                if step_id == 'monitoring':
                    network.validate_evidence(network.from_summary(network_evidence), intent, graph, run_id,
                                              cluster_uuid, credential_evidence, core_evidence)
                    monitoring.parse_artifact(configurations['monitoring'], intent, graph, credential_evidence, run_id, cluster_uuid)
                if step_id == 'network_baseline':
                    core.validate_evidence(core.from_summary(core_evidence), intent, graph, run_id, cluster_uuid, credential_evidence)
                    config = network.parse_artifact(configurations['network'], intent, graph, credential_evidence, run_id, cluster_uuid)
                    if lease.verify_network_attachment(deepcopy(config), cluster_uuid) is not None:
                        raise DispatchError('Verified existing network attachment is required')
                if lease.verify_context(deepcopy(intent), deepcopy(step), dict(configurations)) is not None:
                    raise DispatchError('Runtime context validation did not complete')
                if step_id == 'pc_registration':
                    registration.validate_evidence(preflight, intent, graph, run_id, cluster_uuid, *dependencies,
                        now=self.approvals.clock(), since=_iso(started), admission=True, challenge_id=challenge)
                    for ref in refs:
                        if lease.credential_revision(ref['name']) != ref['version']:
                            raise DispatchError('Active credential revision changed during registration admission')
                    certificates.validate_trust(lease.certificate_trust(trust_ref['name'], trust_ref['version']), trust_ref, policy['minimum_tls'])
                if step_id in {'lifecycle_readiness', 'workload_standards'}:
                    for ref in refs:
                        if lease.credential_revision(ref['name']) != ref['version']:
                            raise DispatchError('Active credential revision changed during lifecycle admission')
                    certificates.validate_trust(lease.certificate_trust(trust_ref['name'], trust_ref['version']), trust_ref, policy['minimum_tls'])
                    lifecycle.validate_compatibility(lease.lifecycle_compatibility(compatibility_ref['name'], compatibility_ref['version']),
                        compatibility_ref, intent, self.approvals.clock())
                if before_dispatch is not None:
                    before_dispatch()
                fence.before_mutation()
                # Last approval/expiry/revocation check, atomically single-use.
                receipt = self.approvals.dispatch_claim(
                    approval_id, intent, graph, run_id, step_id, receipt_id, actor)
                dispatch_id = receipt['dispatch']['id']
                if step_id == 'create_cluster':
                    result = self.foundation(FoundationVMCommand(
                        step_id, configurations['foundation'], dispatch_id, confirmation, fence))
                elif step_id == 'credentials':
                    result = self.credential_lifecycle(CredentialLifecycleCommand(
                        step_id, configurations['credential_lifecycle'], dispatch_id, fence, run_id,
                        cluster_uuid, deepcopy(intent), deepcopy(graph), lease))
                elif step_id == 'identity_security':
                    result = self.identity_security(IdentitySecurityCommand(step_id, configurations['security'],
                        configurations['identity'], dispatch_id, fence))
                elif step_id == 'lifecycle_readiness':
                    result = self.lifecycle_readiness(LifecycleReadinessCommand(step_id, configurations['lifecycle'], dispatch_id, fence))
                elif step_id == 'workload_standards':
                    result = self.workload_standards(WorkloadStandardsCommand(step_id, configurations['workload'], dispatch_id, fence))
                elif step_id == 'pc_registration' and preflight.state.pc_matches:
                    result = {'status': 'success'}  # Already registered: independently verify, never register twice.
                else:
                    key = POST_BINDINGS[step_id]
                    result = self.post_deployment(PostDeploymentCommand(
                        step_id, plans.CONFIG_WORKFLOWS[key], configurations[key], dispatch_id, fence))
                if step_id in {'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'}:
                    for ref in refs:
                        if lease.credential_revision(ref['name']) != ref['version']:
                            raise DispatchError('Active credential revision changed during baseline')
                if step_id in {'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'}:
                    certificates.validate_trust(lease.certificate_trust(trust_ref['name'], trust_ref['version']), trust_ref, policy['minimum_tls'])
                if step_id in {'lifecycle_readiness', 'workload_standards'}:
                    lifecycle.validate_compatibility(lease.lifecycle_compatibility(compatibility_ref['name'], compatibility_ref['version']),
                        compatibility_ref, intent, self.approvals.clock())
                fence.check()
                return result
        except (DispatchError, ApprovalError):
            raise
        except Exception:
            raise DispatchError('Deployment runtime or handler failed; reconcile before retry') from None
