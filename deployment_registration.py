"""B17 registration admission and two-sided readback; live ports are not installed."""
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
import deployment_hardware as hardware
from deployment_approvals import _instant, _iso

CONTRACT = 'deployment-pc-registration.v1'
ADAPTER_CONTRACT = 'pc-registration-readback.v1'
DEPENDENCIES = (('credentials', 'credentials'), ('core_baseline', 'core'), ('network_baseline', 'network'),
                ('monitoring', 'monitoring'), ('identity_security', 'security'), ('certificates', 'certificates'),
                ('hardware_oob', 'hardware'))


class RegistrationError(ValueError):
    pass


def parse_artifact(data, intent, graph, credential_summary, certificate_summary, run_id, cluster_uuid):
    try:
        refs = credentials.desired_refs(credential_summary, intent, graph, run_id, cluster_uuid)
        binding = next(b for b in intent['configuration_bindings'] if b['id'] == 'registration')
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
        if (type(plan) is not dict or set(plan) != {'workflow', 'operations'} or plan['workflow'] != 'post-foundation-baseline' or
                type(plan['operations']) is not list or len(plan['operations']) != 1):
            raise ValueError()
        op = plan['operations'][0]
        if (type(op) is not dict or set(op) != {'id', 'mode', 'reviewed', 'values'} or op['id'] != 'register_prism_central' or
                op['mode'] != 'apply' or op['reviewed'] is not True):
            raise ValueError()
        policy = op['values']
        approved = certificates.policy_for(certificate_summary['artifact'])
        addresses = {intent['targets']['cluster']['virtual_ip'], intent['targets']['prism_central']['ip']}
        expected = {e['address']: e for e in approved['endpoints'] if e['address'] in addresses}
        if (type(policy) is not dict or set(policy) != {'adapter_contract', 'trust_bundle', 'minimum_tls', 'endpoints'} or
                policy['adapter_contract'] != ADAPTER_CONTRACT or policy['trust_bundle'] != approved['trust_bundle'] or
                policy['minimum_tls'] != approved['minimum_tls'] or type(policy['endpoints']) is not list or
                len(policy['endpoints']) != 2 or len(expected) != 2 or
                {e['address']: e for e in policy['endpoints']} != expected):
            raise ValueError()
        return config
    except Exception:
        raise RegistrationError('Approved PC registration artifact is invalid') from None


def policy_for(config):
    return config['plan']['operations'][0]['values']


@dataclass(frozen=True)
class ManagedCluster:
    cluster_uuid: str
    name: str
    virtual_ip: str
    node_serials: tuple[str, ...]
    host_ips: tuple[str, ...]
    cvm_ips: tuple[str, ...]
    connection_state: str
    inventory_synced: bool


@dataclass(frozen=True)
class RegistrationState:
    pc_uuid: str
    pc_ip: str
    pc_version: str
    pe_cluster_uuid: str
    pe_pc_uuids: tuple[str, ...]
    pc_matches: tuple[ManagedCluster, ...]
    registration_task_pending: bool
    inventory_complete: bool
    pe_login_verified: bool
    pc_login_verified: bool
    endpoint_leaf_sha256: tuple[tuple[str, str], ...]
    endpoint_tls_versions: tuple[tuple[str, str], ...]
    tls_verified: bool


@dataclass(frozen=True)
class RegistrationEvidence:
    run_id: str
    plan_id: str
    input_sha256: str
    cluster_uuid: str
    observed_at: str
    active_references_sha256: str
    hardware_input_sha256: str
    trust_sha256: str
    challenge_id: str
    artifact: bytes = field(repr=False)
    state: RegistrationState


def validate_evidence(proof, intent, graph, run_id, cluster_uuid, *dependencies, now=None, since=None,
                      admission=False, challenge_id=None):
    if type(proof) is not RegistrationEvidence or len(dependencies) != 7:
        raise RegistrationError('Independent typed PC registration evidence is required')
    cs, cp, ns, ms, ss, ct, hs = dependencies
    hardware.validate_evidence(hardware.from_summary(hs), intent, graph, run_id, cluster_uuid, cs, cp, ns, ms, ss, ct)
    config = parse_artifact(proof.artifact, intent, graph, cs, ct, run_id, cluster_uuid)
    policy = policy_for(config)
    step = next(s for s in graph['steps'] if s['id'] == 'pc_registration')
    if (proof.run_id != run_id or proof.plan_id != graph['plan_id'] or proof.cluster_uuid != cluster_uuid or
            proof.input_sha256 != step['input_sha256'] or proof.hardware_input_sha256 != hs['inputSha256'] or
            proof.active_references_sha256 != core.refs_digest(cs, intent, graph, run_id, cluster_uuid) or
            proof.trust_sha256 != policy['trust_bundle']['sha256'] or type(proof.challenge_id) is not str or
            str(uuid.UUID(proof.challenge_id)) != proof.challenge_id or uuid.UUID(proof.challenge_id).int == 0 or
            (challenge_id is not None and proof.challenge_id != challenge_id)):
        raise RegistrationError('PC registration evidence is outside the verified deployment scope')
    observed = _instant(proof.observed_at)
    if ((now is not None and (observed > now or now-observed > timedelta(minutes=5))) or
            (since is not None and observed < _instant(since))):
        raise RegistrationError('PC registration evidence is stale')
    state = proof.state
    pc, cluster = intent['targets']['prism_central'], intent['targets']['cluster']
    if (type(state) is not RegistrationState or state.pc_uuid != pc['uuid'] or state.pc_ip != pc['ip'] or
            state.pc_version != intent['software']['pc'] or state.pe_cluster_uuid != cluster_uuid or type(state.pe_pc_uuids) is not tuple or type(state.pc_matches) is not tuple or
            state.registration_task_pending is not False or any(v is not True for v in
                (state.inventory_complete, state.pe_login_verified, state.pc_login_verified, state.tls_verified))):
        raise RegistrationError('PC identity, complete inventory, trust or settled registration is not proven')
    expected_leafs = {e['address']: e['leaf_sha256'] for e in policy['endpoints']}
    if (type(state.endpoint_leaf_sha256) is not tuple or len(state.endpoint_leaf_sha256) != 2 or
            any(type(e) is not tuple or len(e) != 2 for e in state.endpoint_leaf_sha256) or
            dict(state.endpoint_leaf_sha256) != expected_leafs or type(state.endpoint_tls_versions) is not tuple or
            len(state.endpoint_tls_versions) != 2 or any(type(e) is not tuple or len(e) != 2 for e in state.endpoint_tls_versions) or
            {e[0] for e in state.endpoint_tls_versions} != set(expected_leafs) or
            any(e[1] not in certificates.TLS_VERSIONS or certificates.TLS_VERSIONS[e[1]] < certificates.TLS_VERSIONS[policy['minimum_tls']]
                for e in state.endpoint_tls_versions)):
        raise RegistrationError('Observed endpoint pins and negotiated TLS do not match approved trust')
    # Only wholly absent registration or complete matching registration is safe.
    if admission and state.pe_pc_uuids == () and state.pc_matches == ():
        pass
    else:
        if state.pe_pc_uuids != (pc['uuid'],) or len(state.pc_matches) != 1:
            raise RegistrationError('Registration is partial, conflicting or missing')
        match = state.pc_matches[0]
        nodes = cluster['nodes']
        if (type(match) is not ManagedCluster or match.cluster_uuid != cluster_uuid or match.name != cluster['name'] or
                match.virtual_ip != cluster['virtual_ip'] or match.connection_state != 'CONNECTED' or match.inventory_synced is not True or
                any(type(getattr(match, field)) is not tuple or sorted(getattr(match, field)) != sorted(n[key] for n in nodes)
                    for field, key in (('node_serials', 'serial'), ('host_ips', 'host_ip'), ('cvm_ips', 'cvm_ip'))) or
                sorted(zip(match.node_serials, match.host_ips, match.cvm_ips)) !=
                sorted((n['serial'], n['host_ip'], n['cvm_ip']) for n in nodes)):
            raise RegistrationError('PC managed inventory does not match the verified three-node cluster')
    return {'contract': CONTRACT, 'runId': run_id, 'planId': proof.plan_id, 'inputSha256': proof.input_sha256,
        'clusterUuid': cluster_uuid, 'observedAt': proof.observed_at, 'activeReferencesSha256': proof.active_references_sha256,
        'hardwareInputSha256': proof.hardware_input_sha256, 'trustSha256': proof.trust_sha256, 'challengeId': proof.challenge_id,
        'artifact': config, 'state': asdict(state)}


def bind(record, proof, now, since):
    return validate_evidence(proof, record['intent'], record['graph'], record['id'], record['formedClusterUuid'],
        *(record['steps'][sid]['evidence'][key] for sid, key in DEPENDENCIES), now=now, since=since)


def from_summary(s):
    if (type(s) is not dict or set(s) != {'contract', 'runId', 'planId', 'inputSha256', 'clusterUuid', 'observedAt',
            'activeReferencesSha256', 'hardwareInputSha256', 'trustSha256', 'challengeId', 'artifact', 'state'} or s['contract'] != CONTRACT):
        raise RegistrationError('Stored PC registration evidence is invalid')
    state = deepcopy(s['state'])
    state['pe_pc_uuids'] = tuple(state['pe_pc_uuids'])
    for key in ('endpoint_leaf_sha256', 'endpoint_tls_versions'):
        state[key] = tuple(tuple(e) for e in state[key])
    state['pc_matches'] = tuple(ManagedCluster(**{**n, **{k: tuple(n[k]) for k in ('node_serials', 'host_ips', 'cvm_ips')}})
                                for n in state['pc_matches'])
    return RegistrationEvidence(s['runId'], s['planId'], s['inputSha256'], s['clusterUuid'], s['observedAt'],
        s['activeReferencesSha256'], s['hardwareInputSha256'], s['trustSha256'], s['challengeId'],
        plans.canonical_json(s['artifact']).encode(), RegistrationState(**state))


class RegistrationProbe:
    """Trusted read-only reader uses pinned PE/PC material and TLS before auth.

    read(intent, cluster_uuid, materials, context, policy) -> RegistrationState
    must enumerate complete conflict-scoped PC inventory (UUID/name/VIP/node
    collisions, with bounded pagination) and PE registration, not job results.
    No live reader is installed. No redirects, discovery targets or writes.
    """
    def __init__(self, secrets, trust_store, reader, configurations, clock):
        self.secrets, self.trust_store, self.reader = secrets, trust_store, reader
        self.configurations, self.clock = configurations, clock

    def observe(self, intent, graph, run_id, *dependencies, admission=False, challenge_id=None):
        try:
            intent, graph, dependencies = deepcopy((intent, graph, dependencies))
            cs, cp, ns, ms, ss, ct, hs = dependencies
            hardware.validate_evidence(hardware.from_summary(hs), intent, graph, run_id, cs['clusterUuid'], cs, cp, ns, ms, ss, ct)
            data = self.configurations('registration')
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
                proof = RegistrationEvidence(run_id, graph['plan_id'], next(s['input_sha256'] for s in graph['steps'] if s['id'] == 'pc_registration'),
                    cs['clusterUuid'], _iso(self.clock()), core.refs_digest(cs, intent, graph, run_id, cs['clusterUuid']),
                    hs['inputSha256'], ref['sha256'], challenge_id or str(uuid.uuid4()), data, state)
                validate_evidence(proof, intent, graph, run_id, cs['clusterUuid'], *dependencies, now=self.clock(),
                                  admission=admission, challenge_id=challenge_id)
                return proof
        except Exception:
            raise RegistrationError('Independent PC registration observation is not proven') from None


class RegistrationVerifier:
    def __init__(self, observer, pe_probe, dependencies_for_run, other):
        self.observer, self.pe_probe, self.dependencies_for_run, self.other = observer, pe_probe, dependencies_for_run, other
    def verify(self, intent, graph, run_id, step_id):
        if step_id != 'pc_registration':
            return self.other.verify(intent, graph, run_id, step_id)
        from deployment_controller import Verification
        deps = deepcopy(self.dependencies_for_run(run_id))
        proof = deepcopy(self.observer.observe(intent, graph, run_id, *deps))
        pe = self.pe_probe.observe(intent, graph, credential_ref=deps[0]['artifact']['accounts']['pe']['desired'],
            lifecycle_artifact=plans.canonical_json(deps[0]['artifact']).encode())
        validate_evidence(proof, intent, graph, run_id, pe.cluster_uuid, *deps, now=self.pe_probe.clock())
        return Verification(run_id, step_id, proof.input_sha256, 'registration:'+uuid.uuid4().hex, pe, registration=proof)


class RegistrationReconciler:
    def __init__(self, observer, other):
        self.observer, self.other = observer, other
    @contextmanager
    def inspect(self, request, record):
        with self.other.inspect(request, record) as lease:
            proof = lease.evidence
            if request.action == 'resume' and any(s.step_id == 'pc_registration' for s in proof.verified_steps):
                deps = [record['steps'][sid]['evidence'][key] for sid, key in DEPENDENCIES]
                evidence = deepcopy(self.observer.observe(record['intent'], record['graph'], record['id'], *deepcopy(deps), challenge_id=request.id))
                validate_evidence(evidence, record['intent'], record['graph'], record['id'], record['formedClusterUuid'],
                    *deps, since=request.started_at, challenge_id=request.id)
                proof = replace(proof, verified_steps=tuple(replace(s, registration=evidence) if s.step_id == 'pc_registration' else s
                                                         for s in proof.verified_steps))
            class Lease:
                evidence = proof
                def check(self):
                    return lease.check()
            yield Lease()
