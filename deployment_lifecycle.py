"""B18 evidence-only lifecycle readiness; no upgrade or live reader implementation."""
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from dataclasses import asdict, dataclass, field, replace
from datetime import timedelta
import hashlib
import json
import re
import ssl
import uuid

import deployment_intent as plans
import deployment_core as core
import deployment_credentials as credentials
import deployment_certificates as certificates
import deployment_registration as registration
from deployment_approvals import _instant, _iso

CONTRACT = 'deployment-lifecycle-readiness.v1'
ADAPTER_CONTRACT = 'lifecycle-readiness-readback.v1'
COMPATIBILITY_CONTRACT = 'deployment-lifecycle-compatibility.v1'
DEPENDENCIES = (*registration.DEPENDENCIES, ('pc_registration', 'registration'))


class LifecycleError(ValueError):
    pass


def _reference(ref):
    return (type(ref) is dict and set(ref) == {'name', 'version', 'sha256'} and certificates._digest(ref['sha256']) and
        all(type(ref[k]) is str and re.fullmatch(plans.IDENTIFIER, ref[k]) and len(ref[k]) <= 128 and
            ref[k].casefold() not in {'latest', 'current', 'default', 'active', 'stable', 'head', 'main', 'master'}
            for k in ('name', 'version')))


def parse_artifact(data, intent, graph, credential_summary, certificate_summary, run_id, cluster_uuid):
    try:
        refs = credentials.desired_refs(credential_summary, intent, graph, run_id, cluster_uuid)
        binding = next(b for b in intent['configuration_bindings'] if b['id'] == 'lifecycle')
        if (plans.validate_graph(graph, intent) or type(data) is not bytes or len(data) > 65536 or
                hashlib.sha256(data).hexdigest() != binding['sha256']):
            raise ValueError()
        config = json.loads(data.decode('utf-8'), object_pairs_hook=core._unique)
        if (type(config) is not dict or set(config) != {'ztf_orchestrator', 'target', 'plan'} or
                plans.canonical_json(config).encode() != data or config['ztf_orchestrator'] != {
                    'workflow_family': 'post_foundation', 'execution_mode': 'orchestrator_managed_plan'} or
                config['target'] != {'prism_element_ip': intent['targets']['cluster']['virtual_ip'],
                    'cluster_name': intent['targets']['cluster']['name'], 'prism_central_ip': intent['targets']['prism_central']['ip'],
                    'pe_credential': refs['pe']['name'], 'cvm_credential': refs['cluster']['name'], 'pc_credential': refs['pc']['name']}):
            raise ValueError()
        plan = config['plan']
        if (type(plan) is not dict or set(plan) != {'workflow', 'operations'} or plan['workflow'] != 'lifecycle-readiness' or
                type(plan['operations']) is not list or len(plan['operations']) != 1):
            raise ValueError()
        op = plan['operations'][0]
        if (type(op) is not dict or set(op) != {'id', 'mode', 'reviewed', 'values'} or op['id'] != 'lifecycle_readiness_evidence' or
                op['mode'] != 'evidence' or type(op['reviewed']) is not bool):
            raise ValueError()
        policy = op['values']
        approved = certificates.policy_for(certificate_summary['artifact'])
        addresses = {intent['targets']['cluster']['virtual_ip'], intent['targets']['prism_central']['ip']}
        expected = {e['address']: e for e in approved['endpoints'] if e['address'] in addresses}
        if (type(policy) is not dict or set(policy) != {'adapter_contract', 'trust_bundle', 'minimum_tls', 'endpoints', 'compatibility'} or
                policy['adapter_contract'] != ADAPTER_CONTRACT or policy['trust_bundle'] != approved['trust_bundle'] or
                policy['minimum_tls'] != approved['minimum_tls'] or not _reference(policy['compatibility']) or
                type(policy['endpoints']) is not list or len(policy['endpoints']) != 2 or len(expected) != 2 or
                {e['address']: e for e in policy['endpoints']} != expected):
            raise ValueError()
        return config
    except Exception:
        raise LifecycleError('Approved lifecycle readiness artifact is invalid') from None


def policy_for(config):
    return config['plan']['operations'][0]['values']


@dataclass(frozen=True)
class CompatibilityBundle:
    name: str
    revision: str
    data: bytes = field(repr=False)


def validate_compatibility(material, ref, intent, now):
    """Validate actual approved offline snapshot; no automatic vendor lookup."""
    try:
        if (type(material) is not CompatibilityBundle or not _reference(ref) or material.name != ref['name'] or
                material.revision != ref['version'] or type(material.data) is not bytes or len(material.data) > 65536 or
                hashlib.sha256(material.data).hexdigest() != ref['sha256']):
            raise ValueError()
        record = json.loads(material.data.decode('utf-8'), object_pairs_hook=core._unique)
        if (type(record) is not dict or set(record) != {'contract', 'profile_id', 'hardware', 'software', 'builds', 'source',
                'support', 'valid_from', 'valid_until'} or plans.canonical_json(record).encode() != material.data or
                record['contract'] != COMPATIBILITY_CONTRACT or record['profile_id'] != intent['profile_id'] or
                any(plans.canonical_json(record[k]) != plans.canonical_json(intent[k]) for k in ('hardware', 'software', 'builds')) or
                record['support'] != 'supported' or not _reference(record['source'])):
            raise ValueError()
        start, end = _instant(record['valid_from']), _instant(record['valid_until'])
        if not start <= now < end or end-start > timedelta(days=90):
            raise ValueError()
        return record
    except Exception:
        raise LifecycleError('Pinned compatibility snapshot is invalid, unsupported or expired') from None


@dataclass(frozen=True)
class LifecycleNode:
    serial: str
    system_uuid: str
    host_ip: str
    cvm_ip: str
    aos_version: str
    ahv_version: str
    firmware: dict = field(repr=False)


@dataclass(frozen=True)
class LifecycleState:
    cluster_uuid: str
    pc_uuid: str
    pc_ip: str
    pe_pc_uuid: str
    pc_cluster_uuid: str
    registration_connected: bool
    registration_synced: bool
    pe_versions: dict
    pc_versions: dict
    nodes: tuple[LifecycleNode, ...]
    inventory_complete: bool
    inventory_task_pending: bool
    update_task_pending: bool
    reboot_required: bool
    cluster_healthy: bool
    inventory_report_sha256: str
    inventory_completed_at: str
    ncc_report_sha256: str
    ncc_completed_at: str
    ncc_passed: bool
    precheck_report_sha256: str
    prechecks_completed_at: str
    prechecks_passed: bool
    critical_findings: int
    warning_findings: int
    pe_login_verified: bool
    pc_login_verified: bool
    endpoint_leaf_sha256: tuple[tuple[str, str], ...]
    endpoint_tls_versions: tuple[tuple[str, str], ...]
    tls_verified: bool


@dataclass(frozen=True)
class LifecycleEvidence:
    run_id: str
    plan_id: str
    input_sha256: str
    cluster_uuid: str
    observed_at: str
    active_references_sha256: str
    registration_input_sha256: str
    trust_sha256: str
    compatibility_sha256: str
    challenge_id: str
    artifact: bytes = field(repr=False)
    compatibility_artifact: bytes = field(repr=False)
    state: LifecycleState


def validate_evidence(proof, intent, graph, run_id, cluster_uuid, *dependencies, now=None, since=None, challenge_id=None):
    if type(proof) is not LifecycleEvidence or len(dependencies) != 8:
        raise LifecycleError('Independent typed lifecycle readiness evidence is required')
    cs, cp, ns, ms, ss, ct, hs, rs = dependencies
    registration.validate_evidence(registration.from_summary(rs), intent, graph, run_id, cluster_uuid, *dependencies[:-1])
    config = parse_artifact(proof.artifact, intent, graph, cs, ct, run_id, cluster_uuid)
    policy = policy_for(config)
    step = next(s for s in graph['steps'] if s['id'] == 'lifecycle_readiness')
    if (proof.run_id != run_id or proof.plan_id != graph['plan_id'] or proof.cluster_uuid != cluster_uuid or
            proof.input_sha256 != step['input_sha256'] or proof.registration_input_sha256 != rs['inputSha256'] or
            proof.active_references_sha256 != core.refs_digest(cs, intent, graph, run_id, cluster_uuid) or
            proof.trust_sha256 != policy['trust_bundle']['sha256'] or proof.compatibility_sha256 != policy['compatibility']['sha256'] or
            type(proof.challenge_id) is not str or str(uuid.UUID(proof.challenge_id)) != proof.challenge_id or
            uuid.UUID(proof.challenge_id).int == 0 or (challenge_id is not None and proof.challenge_id != challenge_id)):
        raise LifecycleError('Lifecycle readiness evidence is outside the verified deployment scope')
    observed = _instant(proof.observed_at)
    ref = policy['compatibility']
    compatibility = validate_compatibility(CompatibilityBundle(ref['name'], ref['version'], proof.compatibility_artifact),
                                          ref, intent, observed if now is None else now)
    # Historical proof must also have been valid when observed, even on live revalidation.
    validate_compatibility(CompatibilityBundle(ref['name'], ref['version'], proof.compatibility_artifact), ref, intent, observed)
    state, pc, versions = proof.state, intent['targets']['prism_central'], intent['software']
    if (type(state) is not LifecycleState or state.cluster_uuid != cluster_uuid or state.pc_uuid != pc['uuid'] or state.pc_ip != pc['ip'] or state.pe_pc_uuid != pc['uuid'] or state.pc_cluster_uuid != cluster_uuid or
            type(state.pe_versions) is not dict or state.pe_versions != {k: versions[k] for k in ('aos', 'ahv', 'ncc', 'lcm')} or
            type(state.pc_versions) is not dict or state.pc_versions != {k: versions[k] for k in ('pc', 'lcm')} or
            any(v is not True for v in (state.inventory_complete, state.cluster_healthy, state.ncc_passed, state.prechecks_passed,
                                       state.registration_connected, state.registration_synced,
                                       state.pe_login_verified, state.pc_login_verified, state.tls_verified)) or
            any(v is not False for v in (state.inventory_task_pending, state.update_task_pending, state.reboot_required)) or
            any(type(v) is not int or v != 0 for v in (state.critical_findings, state.warning_findings))):
        raise LifecycleError('Lifecycle versions, settled tasks, health or readiness checks are not proven')
    targets = {n['serial']: n for n in intent['targets']['cluster']['nodes']}
    ids = {n['serial'].casefold(): n['system_uuid'] for n in hs['nodes']}
    if type(state.nodes) is not tuple or len(state.nodes) != 3:
        raise LifecycleError('Lifecycle inventory must cover all three nodes')
    seen = set()
    for n in state.nodes:
        if type(n) is not LifecycleNode or type(n.serial) is not str or n.serial not in targets or n.serial in seen:
            raise LifecycleError('Lifecycle node identity is invalid')
        target = targets[n.serial]
        if (n.system_uuid != ids[n.serial.casefold()] or n.host_ip != target['host_ip'] or n.cvm_ip != target['cvm_ip'] or
                n.aos_version != versions['aos'] or n.ahv_version != versions['ahv'] or type(n.firmware) is not dict or
                plans.canonical_json(n.firmware) != plans.canonical_json(intent['hardware']['firmware'])):
            raise LifecycleError('Lifecycle node inventory differs from verified hardware or versions')
        seen.add(n.serial)
    expected_leafs = {e['address']: e['leaf_sha256'] for e in policy['endpoints']}
    if (type(state.endpoint_leaf_sha256) is not tuple or len(state.endpoint_leaf_sha256) != 2 or
            any(type(e) is not tuple or len(e) != 2 for e in state.endpoint_leaf_sha256) or dict(state.endpoint_leaf_sha256) != expected_leafs or
            type(state.endpoint_tls_versions) is not tuple or len(state.endpoint_tls_versions) != 2 or
            any(type(e) is not tuple or len(e) != 2 for e in state.endpoint_tls_versions) or
            {e[0] for e in state.endpoint_tls_versions} != set(expected_leafs) or
            any(e[1] not in certificates.TLS_VERSIONS or certificates.TLS_VERSIONS[e[1]] < certificates.TLS_VERSIONS[policy['minimum_tls']]
                for e in state.endpoint_tls_versions)):
        raise LifecycleError('Lifecycle endpoint trust is not proven')
    completed = [_instant(getattr(state, k)) for k in ('inventory_completed_at', 'ncc_completed_at', 'prechecks_completed_at')]
    if (any(not certificates._digest(getattr(state, k)) for k in ('inventory_report_sha256', 'ncc_report_sha256', 'precheck_report_sha256')) or
            any(t > observed or observed-t > timedelta(minutes=5) for t in completed) or
            (now is not None and (observed > now or now-observed > timedelta(minutes=5))) or
            (since is not None and min(observed, *completed) < _instant(since))):
        raise LifecycleError('Lifecycle inventory or readiness reports are stale or invalid')
    return {'contract': CONTRACT, 'runId': run_id, 'planId': proof.plan_id, 'inputSha256': proof.input_sha256,
        'clusterUuid': cluster_uuid, 'observedAt': proof.observed_at, 'activeReferencesSha256': proof.active_references_sha256,
        'registrationInputSha256': proof.registration_input_sha256, 'trustSha256': proof.trust_sha256,
        'compatibilitySha256': proof.compatibility_sha256, 'challengeId': proof.challenge_id, 'artifact': config,
        'compatibilityArtifact': compatibility, 'state': asdict(state)}


def bind(record, proof, now, since):
    return validate_evidence(proof, record['intent'], record['graph'], record['id'], record['formedClusterUuid'],
        *(record['steps'][sid]['evidence'][key] for sid, key in DEPENDENCIES), now=now, since=since)


def from_summary(s):
    if (type(s) is not dict or set(s) != {'contract', 'runId', 'planId', 'inputSha256', 'clusterUuid', 'observedAt',
            'activeReferencesSha256', 'registrationInputSha256', 'trustSha256', 'compatibilitySha256', 'challengeId',
            'artifact', 'compatibilityArtifact', 'state'} or s['contract'] != CONTRACT):
        raise LifecycleError('Stored lifecycle readiness evidence is invalid')
    state = deepcopy(s['state'])
    state['nodes'] = tuple(LifecycleNode(**n) for n in state['nodes'])
    for key in ('endpoint_leaf_sha256', 'endpoint_tls_versions'):
        state[key] = tuple(tuple(e) for e in state[key])
    return LifecycleEvidence(s['runId'], s['planId'], s['inputSha256'], s['clusterUuid'], s['observedAt'],
        s['activeReferencesSha256'], s['registrationInputSha256'], s['trustSha256'], s['compatibilitySha256'], s['challengeId'],
        plans.canonical_json(s['artifact']).encode(), plans.canonical_json(s['compatibilityArtifact']).encode(), LifecycleState(**state))


class LifecycleProbe:
    """Trusted read-only reader uses pinned PE/PC material and TLS before auth.

    read(intent, cluster_uuid, materials, context, policy) -> LifecycleState
    must independently read complete PE/PC lifecycle inventory and fresh
    NCC/precheck reports, with bounded pagination; never reuse job success.
    No live reader is installed. Read settled inventory/NCC/precheck reports only;
    no refresh, update, download, firmware, reboot, remediation or job submissions.
    """
    def __init__(self, secrets, trust_store, compatibility_store, reader, configurations, clock):
        self.secrets, self.trust_store, self.reader = secrets, trust_store, reader
        self.configurations, self.clock = configurations, clock
        self.compatibility_store = compatibility_store

    def observe(self, intent, graph, run_id, *dependencies, challenge_id=None):
        try:
            intent, graph, dependencies = deepcopy((intent, graph, dependencies))
            cs, cp, ns, ms, ss, ct, hs, rs = dependencies
            registration.validate_evidence(registration.from_summary(rs), intent, graph, run_id, cs['clusterUuid'], *dependencies[:-1])
            data = self.configurations('lifecycle')
            policy = policy_for(parse_artifact(data, intent, graph, cs, ct, run_id, cs['clusterUuid']))
            refs = credentials.desired_refs(cs, intent, graph, run_id, cs['clusterUuid'])
            with ExitStack() as stack:
                ref = policy['trust_bundle']
                trust = stack.enter_context(self.trust_store.acquire(ref['name'], ref['version']))
                material = trust.material
                context = certificates.validate_trust(material, ref, policy['minimum_tls'])
                anchors = context.get_ca_certs(binary_form=True)
                if trust.check() is not None:
                    raise ValueError()
                cr = policy['compatibility']
                compatibility = stack.enter_context(self.compatibility_store.acquire(cr['name'], cr['version']))
                bundle = compatibility.material
                validate_compatibility(bundle, cr, intent, self.clock())
                if compatibility.check() is not None:
                    raise ValueError()
                leases, materials = {}, {}
                for key in ('pe', 'pc'):
                    r = refs[key]
                    lease = stack.enter_context(self.secrets.acquire(r['name'], r['version']))
                    secret = lease.credential
                    if (type(secret) is not credentials.SecretMaterial or secret.name != r['name'] or secret.revision != r['version'] or
                            type(secret.username) is not str or not re.fullmatch(r'[A-Za-z0-9_.@-]{1,128}', secret.username) or
                            (key == 'pe' and secret.username != 'admin') or type(secret.password) is not str or not secret.password or lease.check() is not None):
                        raise ValueError()
                    leases[key], materials[key] = lease, secret
                state = deepcopy(self.reader.read(deepcopy(intent), cs['clusterUuid'], dict(materials), context, deepcopy(policy)))
                if (context.verify_mode != ssl.CERT_REQUIRED or context.check_hostname is not True or
                        context.hostname_checks_common_name is not False or context.minimum_version != certificates.TLS_VERSIONS[policy['minimum_tls']] or
                        context.maximum_version != ssl.TLSVersion.TLSv1_3 or context.get_ca_certs(binary_form=True) != anchors):
                    raise ValueError()
                for key, lease in leases.items():
                    if lease.check() is not None or lease.credential != materials[key]:
                        raise ValueError()
                if trust.check() is not None or trust.material != material:
                    raise ValueError()
                if compatibility.check() is not None or compatibility.material != bundle:
                    raise ValueError()
                validate_compatibility(bundle, cr, intent, self.clock())
                proof = LifecycleEvidence(run_id, graph['plan_id'], next(s['input_sha256'] for s in graph['steps'] if s['id'] == 'lifecycle_readiness'),
                    cs['clusterUuid'], _iso(self.clock()), core.refs_digest(cs, intent, graph, run_id, cs['clusterUuid']),
                    rs['inputSha256'], ref['sha256'], cr['sha256'], challenge_id or str(uuid.uuid4()), data, bundle.data, state)
                validate_evidence(proof, intent, graph, run_id, cs['clusterUuid'], *dependencies, now=self.clock(),
                                  challenge_id=challenge_id)
                return proof
        except Exception:
            raise LifecycleError('Independent lifecycle readiness observation is not proven') from None


class LifecycleVerifier:
    def __init__(self, observer, pe_probe, dependencies_for_run, other):
        self.observer, self.pe_probe, self.dependencies_for_run, self.other = observer, pe_probe, dependencies_for_run, other
    def verify(self, intent, graph, run_id, step_id):
        if step_id != 'lifecycle_readiness':
            return self.other.verify(intent, graph, run_id, step_id)
        from deployment_controller import Verification
        deps = deepcopy(self.dependencies_for_run(run_id))
        proof = deepcopy(self.observer.observe(intent, graph, run_id, *deps))
        pe = self.pe_probe.observe(intent, graph, credential_ref=deps[0]['artifact']['accounts']['pe']['desired'],
            lifecycle_artifact=plans.canonical_json(deps[0]['artifact']).encode())
        validate_evidence(proof, intent, graph, run_id, pe.cluster_uuid, *deps, now=self.pe_probe.clock())
        return Verification(run_id, step_id, proof.input_sha256, 'lifecycle:'+uuid.uuid4().hex, pe, lifecycle=proof)


class LifecycleReconciler:
    def __init__(self, observer, other):
        self.observer, self.other = observer, other
    @contextmanager
    def inspect(self, request, record):
        with self.other.inspect(request, record) as lease:
            proof = lease.evidence
            if request.action == 'resume' and any(s.step_id == 'lifecycle_readiness' for s in proof.verified_steps):
                deps = [record['steps'][sid]['evidence'][key] for sid, key in DEPENDENCIES]
                evidence = deepcopy(self.observer.observe(record['intent'], record['graph'], record['id'], *deepcopy(deps), challenge_id=request.id))
                validate_evidence(evidence, record['intent'], record['graph'], record['id'], record['formedClusterUuid'],
                    *deps, since=request.started_at, challenge_id=request.id)
                proof = replace(proof, verified_steps=tuple(replace(s, lifecycle=evidence) if s.step_id == 'lifecycle_readiness' else s
                                                         for s in proof.verified_steps))
            class Lease:
                evidence = proof
                def check(self):
                    return lease.check()
            yield Lease()
