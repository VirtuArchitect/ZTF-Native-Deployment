"""B19 evidence-only workload standards; no VM mutation or installed live reader."""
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
import deployment_lifecycle as lifecycle
from deployment_approvals import _instant, _iso

CONTRACT = 'deployment-workload-standards.v1'
ADAPTER_CONTRACT = 'workload-standards-readback.v1'
DEPENDENCIES = (*lifecycle.DEPENDENCIES, ('lifecycle_readiness', 'lifecycle'))


class WorkloadError(ValueError):
    pass


def _uuid(value):
    try:
        return type(value) is str and str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0
    except (ValueError, TypeError, AttributeError):
        return False


def _standards(rows):
    if type(rows) is not list or not 1 <= len(rows) <= 16:
        return False
    seen = set()
    for row in rows:
        if type(row) is not dict or set(row) != {'uuid', 'name', 'num_vcpus', 'memory_mib', 'boot_type',
                'secure_boot', 'ngt_enabled', 'power_state', 'network_uuids', 'storage_container_uuid', 'categories'}:
            return False
        if (not _uuid(row['uuid']) or row['uuid'] in seen or not _uuid(row['storage_container_uuid']) or
                type(row['name']) is not str or not re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', row['name']) or
                type(row['num_vcpus']) is not int or not 1 <= row['num_vcpus'] <= 256 or
                type(row['memory_mib']) is not int or not 128 <= row['memory_mib'] <= 16777216 or
                row['boot_type'] not in ('LEGACY', 'UEFI') or type(row['secure_boot']) is not bool or
                (row['secure_boot'] and row['boot_type'] != 'UEFI') or type(row['ngt_enabled']) is not bool or
                row['power_state'] not in ('ON', 'OFF') or type(row['network_uuids']) is not list or
                not 1 <= len(row['network_uuids']) <= 8 or any(not _uuid(n) for n in row['network_uuids']) or
                len(set(row['network_uuids'])) != len(row['network_uuids']) or type(row['categories']) is not dict or
                not 1 <= len(row['categories']) <= 16 or any(type(v) is not str or
                    not re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', v) for pair in row['categories'].items() for v in pair)):
            return False
        seen.add(row['uuid'])
    return True


def parse_artifact(data, intent, graph, credential_summary, certificate_summary, run_id, cluster_uuid):
    try:
        refs = credentials.desired_refs(credential_summary, intent, graph, run_id, cluster_uuid)
        binding = next(b for b in intent['configuration_bindings'] if b['id'] == 'workload')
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
        if (type(plan) is not dict or set(plan) != {'workflow', 'operations'} or plan['workflow'] != 'workload-standards' or
                type(plan['operations']) is not list or len(plan['operations']) != 1):
            raise ValueError()
        op = plan['operations'][0]
        if (type(op) is not dict or set(op) != {'id', 'mode', 'reviewed', 'values'} or op['id'] != 'workload_standards_evidence' or
                op['mode'] != 'evidence' or type(op['reviewed']) is not bool):
            raise ValueError()
        policy = op['values']
        approved = certificates.policy_for(certificate_summary['artifact'])
        addresses = {intent['targets']['cluster']['virtual_ip'], intent['targets']['prism_central']['ip']}
        expected = {e['address']: e for e in approved['endpoints'] if e['address'] in addresses}
        if (type(policy) is not dict or set(policy) != {'adapter_contract', 'trust_bundle', 'minimum_tls', 'endpoints', 'compatibility', 'vms'} or
                policy['adapter_contract'] != ADAPTER_CONTRACT or policy['trust_bundle'] != approved['trust_bundle'] or
                policy['minimum_tls'] != approved['minimum_tls'] or not lifecycle._reference(policy['compatibility']) or not _standards(policy['vms']) or
                type(policy['endpoints']) is not list or len(policy['endpoints']) != 2 or len(expected) != 2 or
                {e['address']: e for e in policy['endpoints']} != expected):
            raise ValueError()
        return config
    except Exception:
        raise WorkloadError('Approved workload standards artifact is invalid') from None


def policy_for(config):
    return config['plan']['operations'][0]['values']


def validate_policy_dependencies(policy, network_summary, lifecycle_summary):
    if policy['compatibility'] != lifecycle.policy_for(lifecycle_summary['artifact'])['compatibility']:
        raise WorkloadError('Workload compatibility must match verified lifecycle snapshot')
    networks = {n['uuid'] for n in network_summary['networks']}
    if any(not set(v['network_uuids']) <= networks for v in policy['vms']):
        raise WorkloadError('Workload networks must match verified network baseline UUIDs')


@dataclass(frozen=True)
class WorkloadVM:
    uuid: str
    name: str
    cluster_uuid: str
    num_vcpus: int
    memory_mib: int
    boot_type: str
    secure_boot: bool
    ngt_enabled: bool
    power_state: str
    network_uuids: tuple[str, ...]
    storage_container_uuid: str
    storage_container_cluster_uuid: str
    categories: tuple[tuple[str, str], ...]
    pending_task: bool


@dataclass(frozen=True)
class WorkloadState:
    cluster_uuid: str
    pc_uuid: str
    registration_connected: bool
    registration_synced: bool
    inventory_complete: bool
    cluster_healthy: bool
    vms: tuple[WorkloadVM, ...]
    pe_login_verified: bool
    pc_login_verified: bool
    endpoint_leaf_sha256: tuple[tuple[str, str], ...]
    endpoint_tls_versions: tuple[tuple[str, str], ...]
    tls_verified: bool


@dataclass(frozen=True)
class WorkloadEvidence:
    run_id: str
    plan_id: str
    input_sha256: str
    cluster_uuid: str
    observed_at: str
    active_references_sha256: str
    lifecycle_input_sha256: str
    trust_sha256: str
    compatibility_sha256: str
    challenge_id: str
    artifact: bytes = field(repr=False)
    compatibility_artifact: bytes = field(repr=False)
    state: WorkloadState


def validate_evidence(proof, intent, graph, run_id, cluster_uuid, *dependencies, now=None, since=None, challenge_id=None):
    if type(proof) is not WorkloadEvidence or len(dependencies) != 9:
        raise WorkloadError('Independent typed workload standards evidence is required')
    cs, cp, ns, ms, ss, ct, hs, rs, ls = dependencies
    lifecycle.validate_evidence(lifecycle.from_summary(ls), intent, graph, run_id, cluster_uuid, *dependencies[:-1])
    config = parse_artifact(proof.artifact, intent, graph, cs, ct, run_id, cluster_uuid)
    policy = policy_for(config)
    validate_policy_dependencies(policy, ns, ls)
    step = next(s for s in graph['steps'] if s['id'] == 'workload_standards')
    if (proof.run_id != run_id or proof.plan_id != graph['plan_id'] or proof.cluster_uuid != cluster_uuid or
            proof.input_sha256 != step['input_sha256'] or proof.lifecycle_input_sha256 != ls['inputSha256'] or
            proof.active_references_sha256 != core.refs_digest(cs, intent, graph, run_id, cluster_uuid) or
            proof.trust_sha256 != policy['trust_bundle']['sha256'] or proof.compatibility_sha256 != policy['compatibility']['sha256'] or
            type(proof.challenge_id) is not str or str(uuid.UUID(proof.challenge_id)) != proof.challenge_id or
            uuid.UUID(proof.challenge_id).int == 0 or (challenge_id is not None and proof.challenge_id != challenge_id)):
        raise WorkloadError('Workload standards evidence is outside the verified deployment scope')
    observed = _instant(proof.observed_at)
    ref = policy['compatibility']
    compatibility = lifecycle.validate_compatibility(lifecycle.CompatibilityBundle(ref['name'], ref['version'], proof.compatibility_artifact),
                                          ref, intent, observed if now is None else now)
    # Historical proof must also have been valid when observed, even on live revalidation.
    lifecycle.validate_compatibility(lifecycle.CompatibilityBundle(ref['name'], ref['version'], proof.compatibility_artifact), ref, intent, observed)
    state, pc = proof.state, intent['targets']['prism_central']
    if (type(state) is not WorkloadState or state.cluster_uuid != cluster_uuid or state.pc_uuid != pc['uuid'] or
            any(v is not True for v in (state.registration_connected, state.registration_synced, state.inventory_complete,
                state.cluster_healthy, state.pe_login_verified, state.pc_login_verified, state.tls_verified)) or
            type(state.vms) is not tuple or len(state.vms) != len(policy['vms'])):
        raise WorkloadError('Complete scoped workload inventory and healthy registered cluster are required')
    expected = {v['uuid']: v for v in policy['vms']}
    networks = {n['uuid'] for n in ns['networks']}
    seen = set()
    for vm in state.vms:
        if type(vm) is not WorkloadVM or type(vm.uuid) is not str or vm.uuid not in expected or vm.uuid in seen:
            raise WorkloadError('Workload identity is invalid, duplicated or outside approved scope')
        actual = asdict(vm)
        if (vm.cluster_uuid != cluster_uuid or vm.storage_container_cluster_uuid != cluster_uuid or vm.pending_task is not False or
                type(vm.network_uuids) is not tuple or type(vm.categories) is not tuple or
                any(type(p) is not tuple or len(p) != 2 for p in vm.categories)):
            raise WorkloadError('Workload placement or settled state is not proven')
        for key in ('cluster_uuid', 'storage_container_cluster_uuid', 'pending_task'):
            actual.pop(key)
        actual['network_uuids'] = list(vm.network_uuids)
        actual['categories'] = dict(vm.categories)
        if (len(actual['categories']) != len(vm.categories) or not _standards([actual]) or
                plans.canonical_json(actual) != plans.canonical_json(expected[vm.uuid]) or
                not set(vm.network_uuids) <= networks):
            raise WorkloadError('Workload standards differ from approved sizing, boot, guest tools, placement or categories')
        seen.add(vm.uuid)
    expected_leafs = {e['address']: e['leaf_sha256'] for e in policy['endpoints']}
    if (type(state.endpoint_leaf_sha256) is not tuple or len(state.endpoint_leaf_sha256) != 2 or
            any(type(e) is not tuple or len(e) != 2 for e in state.endpoint_leaf_sha256) or dict(state.endpoint_leaf_sha256) != expected_leafs or
            type(state.endpoint_tls_versions) is not tuple or len(state.endpoint_tls_versions) != 2 or
            any(type(e) is not tuple or len(e) != 2 for e in state.endpoint_tls_versions) or
            {e[0] for e in state.endpoint_tls_versions} != set(expected_leafs) or
            any(e[1] not in certificates.TLS_VERSIONS or certificates.TLS_VERSIONS[e[1]] < certificates.TLS_VERSIONS[policy['minimum_tls']]
                for e in state.endpoint_tls_versions)):
        raise WorkloadError('Workload endpoint trust is not proven')
    if ((now is not None and (observed > now or now-observed > timedelta(minutes=5))) or
            (since is not None and observed < _instant(since))):
        raise WorkloadError('Workload observation is stale or predates the attempt')
    return {'contract': CONTRACT, 'runId': run_id, 'planId': proof.plan_id, 'inputSha256': proof.input_sha256,
        'clusterUuid': cluster_uuid, 'observedAt': proof.observed_at, 'activeReferencesSha256': proof.active_references_sha256,
        'lifecycleInputSha256': proof.lifecycle_input_sha256, 'trustSha256': proof.trust_sha256,
        'compatibilitySha256': proof.compatibility_sha256, 'challengeId': proof.challenge_id, 'artifact': config,
        'compatibilityArtifact': compatibility, 'state': asdict(state)}


def bind(record, proof, now, since):
    return validate_evidence(proof, record['intent'], record['graph'], record['id'], record['formedClusterUuid'],
        *(record['steps'][sid]['evidence'][key] for sid, key in DEPENDENCIES), now=now, since=since)


def from_summary(s):
    if (type(s) is not dict or set(s) != {'contract', 'runId', 'planId', 'inputSha256', 'clusterUuid', 'observedAt',
            'activeReferencesSha256', 'lifecycleInputSha256', 'trustSha256', 'compatibilitySha256', 'challengeId',
            'artifact', 'compatibilityArtifact', 'state'} or s['contract'] != CONTRACT):
        raise WorkloadError('Stored workload standards evidence is invalid')
    state = deepcopy(s['state'])
    state['vms'] = tuple(WorkloadVM(**{**n, 'network_uuids': tuple(n['network_uuids']),
        'categories': tuple(tuple(p) for p in n['categories'])}) for n in state['vms'])
    for key in ('endpoint_leaf_sha256', 'endpoint_tls_versions'):
        state[key] = tuple(tuple(e) for e in state[key])
    return WorkloadEvidence(s['runId'], s['planId'], s['inputSha256'], s['clusterUuid'], s['observedAt'],
        s['activeReferencesSha256'], s['lifecycleInputSha256'], s['trustSha256'], s['compatibilitySha256'], s['challengeId'],
        plans.canonical_json(s['artifact']).encode(), plans.canonical_json(s['compatibilityArtifact']).encode(), WorkloadState(**state))


class WorkloadProbe:
    """Trusted complete PE/PC readback under pinned secrets, CA and compatibility leases.

    read(intent, cluster_uuid, materials, context, policy) -> WorkloadState.
    Must resolve exact approved VM UUIDs, placement, storage ownership, categories,
    guest-tools and settled tasks with bounded complete pagination. Pins and TLS
    must be checked before auth. No creation, resizing, migration, power actions,
    guest login, template/image import, policy writes or remote job submissions.
    No live reader is installed.
    """
    def __init__(self, secrets, trust_store, compatibility_store, reader, configurations, clock):
        self.secrets, self.trust_store, self.reader = secrets, trust_store, reader
        self.configurations, self.clock = configurations, clock
        self.compatibility_store = compatibility_store

    def observe(self, intent, graph, run_id, *dependencies, challenge_id=None):
        try:
            intent, graph, dependencies = deepcopy((intent, graph, dependencies))
            cs, cp, ns, ms, ss, ct, hs, rs, ls = dependencies
            lifecycle.validate_evidence(lifecycle.from_summary(ls), intent, graph, run_id, cs['clusterUuid'], *dependencies[:-1])
            data = self.configurations('workload')
            policy = policy_for(parse_artifact(data, intent, graph, cs, ct, run_id, cs['clusterUuid']))
            validate_policy_dependencies(policy, ns, ls)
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
                lifecycle.validate_compatibility(bundle, cr, intent, self.clock())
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
                lifecycle.validate_compatibility(bundle, cr, intent, self.clock())
                proof = WorkloadEvidence(run_id, graph['plan_id'], next(s['input_sha256'] for s in graph['steps'] if s['id'] == 'workload_standards'),
                    cs['clusterUuid'], _iso(self.clock()), core.refs_digest(cs, intent, graph, run_id, cs['clusterUuid']),
                    ls['inputSha256'], ref['sha256'], cr['sha256'], challenge_id or str(uuid.uuid4()), data, bundle.data, state)
                validate_evidence(proof, intent, graph, run_id, cs['clusterUuid'], *dependencies, now=self.clock(),
                                  challenge_id=challenge_id)
                return proof
        except Exception:
            raise WorkloadError('Independent workload standards observation is not proven') from None


class WorkloadVerifier:
    def __init__(self, observer, pe_probe, dependencies_for_run, other):
        self.observer, self.pe_probe, self.dependencies_for_run, self.other = observer, pe_probe, dependencies_for_run, other
    def verify(self, intent, graph, run_id, step_id):
        if step_id != 'workload_standards':
            return self.other.verify(intent, graph, run_id, step_id)
        from deployment_controller import Verification
        deps = deepcopy(self.dependencies_for_run(run_id))
        proof = deepcopy(self.observer.observe(intent, graph, run_id, *deps))
        pe = self.pe_probe.observe(intent, graph, credential_ref=deps[0]['artifact']['accounts']['pe']['desired'],
            lifecycle_artifact=plans.canonical_json(deps[0]['artifact']).encode())
        validate_evidence(proof, intent, graph, run_id, pe.cluster_uuid, *deps, now=self.pe_probe.clock())
        return Verification(run_id, step_id, proof.input_sha256, 'workload:'+uuid.uuid4().hex, pe, workload=proof)


class WorkloadReconciler:
    def __init__(self, observer, other):
        self.observer, self.other = observer, other
    @contextmanager
    def inspect(self, request, record):
        with self.other.inspect(request, record) as lease:
            proof = lease.evidence
            if request.action == 'resume' and any(s.step_id == 'workload_standards' for s in proof.verified_steps):
                deps = [record['steps'][sid]['evidence'][key] for sid, key in DEPENDENCIES]
                evidence = deepcopy(self.observer.observe(record['intent'], record['graph'], record['id'], *deepcopy(deps), challenge_id=request.id))
                validate_evidence(evidence, record['intent'], record['graph'], record['id'], record['formedClusterUuid'],
                    *deps, since=request.started_at, challenge_id=request.id)
                proof = replace(proof, verified_steps=tuple(replace(s, workload=evidence) if s.step_id == 'workload_standards' else s
                                                         for s in proof.verified_steps))
            class Lease:
                evidence = proof
                def check(self):
                    return lease.check()
            yield Lease()
