"""B14 read-only identity/security acceptance; no live providers installed."""
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import timedelta
import hashlib
import json
import re
import uuid

import deployment_core as core
import deployment_credentials as credentials
import deployment_intent as plans
import deployment_monitoring as monitoring
from deployment_formation import PECredential
from deployment_approvals import _instant

CONTRACT = 'deployment-identity-security.v1'
IDENTITY_CONTRACT = 'deployment-identity-policy.v1'
MANUAL = ('cvm_aide', 'ahv_aide', 'high_strength_passwords', 'scma_schedule', 'snmpv3_only')
ROLES = ('read_only', 'cluster_admin', 'denied')


class SecurityError(ValueError):
    pass


def _uuid(value):
    return type(value) is str and str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0


def _token(value):
    return type(value) is str and len(value) <= 128 and re.fullmatch(plans.IDENTIFIER, value) is not None


def _load(data, key, intent, graph):
    binding = next(b for b in intent['configuration_bindings'] if b['id'] == key)
    if (plans.validate_graph(graph, intent) or type(data) is not bytes or len(data) > 65536 or
            hashlib.sha256(data).hexdigest() != binding['sha256']):
        raise ValueError()
    value = json.loads(data.decode('utf-8'), object_pairs_hook=core._unique)
    if type(value) is not dict or plans.canonical_json(value).encode() != data:
        raise ValueError()
    return value


def parse_artifacts(security_data, identity_data, intent, graph, credential_summary, run_id, cluster_uuid):
    """Closed verify-only identity policy and existing manual security subset."""
    try:
        refs = credentials.desired_refs(credential_summary, intent, graph, run_id, cluster_uuid)
        target = {'prism_element_ip': intent['targets']['cluster']['virtual_ip'],
            'cluster_name': intent['targets']['cluster']['name'], 'prism_central_ip': intent['targets']['prism_central']['ip'],
            'pe_credential': refs['pe']['name'], 'cvm_credential': refs['cluster']['name'], 'pc_credential': refs['pc']['name']}
        security = _load(security_data, 'security', intent, graph)
        if (set(security) != {'ztf_orchestrator', 'target', 'plan'} or security['target'] != target or
                security['ztf_orchestrator'] != {'workflow_family': 'post_foundation', 'execution_mode': 'orchestrator_managed_plan'}):
            raise ValueError()
        plan = security['plan']
        if (type(plan) is not dict or set(plan) != {'workflow', 'operations'} or plan['workflow'] != 'pe-security-hardening' or
                type(plan['operations']) is not list or len(plan['operations']) != len(MANUAL)):
            raise ValueError()
        seen = set()
        for op in plan['operations']:
            if (type(op) is not dict or set(op) != {'id', 'mode', 'reviewed', 'values'} or op['id'] not in MANUAL or
                    op['id'] in seen or op['mode'] != 'manual' or type(op['reviewed']) is not bool):
                raise ValueError()
            if op['id'] == 'scma_schedule':
                if (type(op['values']) is not dict or set(op['values']) != {'enabled', 'interval_days'} or op['values']['enabled'] is not True or
                        type(op['values']['interval_days']) is not int or not 1 <= op['values']['interval_days'] <= 7):
                    raise ValueError()
            elif type(op['values']) is not dict or set(op['values']) != {'enabled'} or op['values']['enabled'] is not True:
                raise ValueError()
            seen.add(op['id'])
        identity = _load(identity_data, 'identity', intent, graph)
        if (set(identity) != {'contract', 'mode', 'target', 'directory', 'role_mappings', 'probe_credentials'} or
                identity['contract'] != IDENTITY_CONTRACT or identity['mode'] != 'verify_only' or
                identity['target'] != dict(target, prism_central_uuid=intent['targets']['prism_central']['uuid'])):
            raise ValueError()
        directory = identity['directory']
        if (type(directory) is not dict or set(directory) != {'uuid', 'domain', 'servers', 'port', 'tls_required'} or
                not _uuid(directory['uuid']) or not monitoring._text(directory['domain']) or directory['port'] != 636 or
                type(directory['port']) is not int or directory['tls_required'] is not True or
                type(directory['servers']) is not list or not 1 <= len(directory['servers']) <= 4 or
                any(not monitoring._text(s) for s in directory['servers']) or len(set(directory['servers'])) != len(directory['servers'])):
            raise ValueError()
        mappings = identity['role_mappings']
        if type(mappings) is not list or len(mappings) != 2:
            raise ValueError()
        groups, roles = set(), set()
        for mapping in mappings:
            if (type(mapping) is not dict or set(mapping) != {'group_uuid', 'role'} or
                    not _uuid(mapping['group_uuid']) or mapping['group_uuid'] in groups or
                    mapping['role'] not in {'read_only', 'cluster_admin'} or mapping['role'] in roles):
                raise ValueError()
            groups.add(mapping['group_uuid'])
            roles.add(mapping['role'])
        probes = identity['probe_credentials']
        if type(probes) is not dict or set(probes) != set(ROLES):
            raise ValueError()
        names = set()
        managed = {r['name'] for r in refs.values()} | {r['name'] for r in intent['credentials'].values()} | {
            n['bmc_credential']['name'] for n in intent['targets']['cluster']['nodes']}
        for ref in probes.values():
            if (type(ref) is not dict or set(ref) != {'name', 'version'} or not _token(ref['name']) or
                    not _token(ref['version']) or ref['version'].lower() in {'latest', 'current', 'default', 'active'} or
                    ref['name'] in names or ref['name'] in managed):
                raise ValueError()
            names.add(ref['name'])
        return security, identity
    except Exception:
        raise SecurityError('Approved identity/security artifacts are invalid') from None


def refs_digest(identity):
    return hashlib.sha256(plans.canonical_json(identity['probe_credentials']).encode()).hexdigest()


def expected_security(security, intent):
    """Exact control/target matrix, not one aggregate host-success flag."""
    nodes = intent['targets']['cluster']['nodes']
    vip = intent['targets']['cluster']['virtual_ip']
    result = {}
    for op in security['plan']['operations']:
        targets = ([n['cvm_ip'] for n in nodes] if op['id'] == 'cvm_aide' else
                   [n['host_ip'] for n in nodes] if op['id'] == 'ahv_aide' else
                   [vip]+[n['cvm_ip'] for n in nodes]+[n['host_ip'] for n in nodes]
                   if op['id'] in {'high_strength_passwords', 'scma_schedule'} else [vip])
        result[op['id']] = {target: deepcopy(op['values']) for target in targets}
    return result


@dataclass(frozen=True)
class AccessCheck:
    role: str
    authenticated: bool
    read_allowed: bool
    admin_allowed: bool


@dataclass(frozen=True)
class SecurityEvidence:
    run_id: str
    plan_id: str
    input_sha256: str
    cluster_uuid: str
    observed_at: str
    active_references_sha256: str
    monitoring_input_sha256: str
    identity_references_sha256: str
    security_artifact: bytes = field(repr=False)
    identity_artifact: bytes = field(repr=False)
    security_state: dict = field(repr=False)
    identity_state: dict = field(repr=False)
    access_checks: tuple[AccessCheck, ...]
    directory_tls_verified: bool
    management_access_verified: bool


def validate_evidence(proof, intent, graph, run_id, cluster_uuid, credential_summary, core_summary, network_summary,
                      monitoring_summary, now=None, since=None):
    if type(proof) is not SecurityEvidence:
        raise SecurityError('Independent typed identity/security evidence is required')
    monitoring.validate_evidence(monitoring.from_summary(monitoring_summary), intent, graph, run_id, cluster_uuid,
                                 credential_summary, core_summary, network_summary)
    security, identity = parse_artifacts(proof.security_artifact, proof.identity_artifact, intent, graph,
                                         credential_summary, run_id, cluster_uuid)
    step = next(s for s in graph['steps'] if s['id'] == 'identity_security')
    if (proof.run_id != run_id or proof.plan_id != graph['plan_id'] or proof.cluster_uuid != cluster_uuid or
            proof.input_sha256 != step['input_sha256'] or proof.monitoring_input_sha256 != monitoring_summary['inputSha256'] or
            proof.active_references_sha256 != core.refs_digest(credential_summary, intent, graph, run_id, cluster_uuid) or
            proof.identity_references_sha256 != refs_digest(identity)):
        raise SecurityError('Identity/security evidence is outside the verified deployment scope')
    expected_identity = {k: identity[k] for k in ('directory', 'role_mappings')}
    if (type(proof.security_state) is not dict or type(proof.identity_state) is not dict or
            plans.canonical_json(proof.security_state) != plans.canonical_json(expected_security(security, intent)) or
            plans.canonical_json(proof.identity_state) != plans.canonical_json(expected_identity) or
            proof.directory_tls_verified is not True or proof.management_access_verified is not True):
        raise SecurityError('Exact identity/security state and management continuity are unproven')
    expected = {'read_only': (True, True, False), 'cluster_admin': (True, True, True), 'denied': (True, False, False)}
    if type(proof.access_checks) is not tuple or len(proof.access_checks) != 3:
        raise SecurityError('Positive and negative role access checks are required')
    seen = set()
    for check in proof.access_checks:
        if (type(check) is not AccessCheck or check.role not in expected or check.role in seen or
                any(type(v) is not bool for v in (check.authenticated, check.read_allowed, check.admin_allowed)) or
                (check.authenticated, check.read_allowed, check.admin_allowed) != expected[check.role]):
            raise SecurityError('Role access differs from approved least privilege policy')
        seen.add(check.role)
    observed = _instant(proof.observed_at)
    if ((now is not None and (observed > now or now-observed > timedelta(minutes=5))) or
            (since is not None and observed < _instant(since))):
        raise SecurityError('Identity/security evidence is stale')
    return {'contract': CONTRACT, 'runId': run_id, 'planId': proof.plan_id, 'inputSha256': proof.input_sha256,
        'clusterUuid': cluster_uuid, 'observedAt': proof.observed_at, 'activeReferencesSha256': proof.active_references_sha256,
        'monitoringInputSha256': proof.monitoring_input_sha256, 'identityReferencesSha256': proof.identity_references_sha256,
        'securityArtifact': security, 'identityArtifact': identity, 'securityState': deepcopy(proof.security_state),
        'identityState': deepcopy(proof.identity_state), 'accessChecks': [vars(c) for c in proof.access_checks],
        'directoryTlsVerified': proof.directory_tls_verified, 'managementAccessVerified': proof.management_access_verified}


def bind(record, proof, now, since):
    dependencies = [record['steps'][sid]['evidence'][key] for sid, key in
        [('credentials', 'credentials'), ('core_baseline', 'core'), ('network_baseline', 'network'), ('monitoring', 'monitoring')]]
    return validate_evidence(proof, record['intent'], record['graph'], record['id'], record['formedClusterUuid'],
                             *dependencies, now, since)


def from_summary(s):
    keys = {'contract', 'runId', 'planId', 'inputSha256', 'clusterUuid', 'observedAt', 'activeReferencesSha256',
        'monitoringInputSha256', 'identityReferencesSha256', 'securityArtifact', 'identityArtifact', 'securityState',
        'identityState', 'accessChecks', 'directoryTlsVerified', 'managementAccessVerified'}
    if type(s) is not dict or set(s) != keys or s['contract'] != CONTRACT:
        raise SecurityError('Stored identity/security evidence is invalid')
    return SecurityEvidence(s['runId'], s['planId'], s['inputSha256'], s['clusterUuid'], s['observedAt'],
        s['activeReferencesSha256'], s['monitoringInputSha256'], s['identityReferencesSha256'],
        plans.canonical_json(s['securityArtifact']).encode(), plans.canonical_json(s['identityArtifact']).encode(),
        deepcopy(s['securityState']), deepcopy(s['identityState']), tuple(AccessCheck(**c) for c in s['accessChecks']),
        s['directoryTlsVerified'], s['managementAccessVerified'])


class SecurityProbe:
    """Pin actual role-probe secrets across independent read-only observations.

    reader.configuration(id) supplies exact approved bytes. reader.observe gets
    the three leased PECredential objects by role, never resolves names again,
    and performs only login/read/effective-permission checks at the frozen PE.
    No privileged mutation may be used to test admin permission. No live reader
    or credential store is installed by this module.
    """
    def __init__(self, credential_store, reader):
        self.credential_store, self.reader = credential_store, reader

    def observe(self, intent, graph, run_id, credential_summary, core_summary, network_summary, monitoring_summary):
        try:
            scope = deepcopy((intent, graph, credential_summary, core_summary, network_summary, monitoring_summary))
            intent, graph, credential_summary, core_summary, network_summary, monitoring_summary = scope
            cluster_uuid = credential_summary['clusterUuid']
            monitoring.validate_evidence(monitoring.from_summary(monitoring_summary), intent, graph, run_id, cluster_uuid,
                                         credential_summary, core_summary, network_summary)
            _, identity = parse_artifacts(self.reader.configuration('security'), self.reader.configuration('identity'),
                intent, graph, credential_summary, run_id, cluster_uuid)
            with ExitStack() as stack:
                leases, materials, principals = [], {}, set()
                for role, ref in identity['probe_credentials'].items():
                    lease = stack.enter_context(self.credential_store.acquire(ref['name'], ref['version']))
                    material = lease.credential
                    if (type(material) is not PECredential or material.name != ref['name'] or material.revision != ref['version'] or
                            type(material.username) is not str or type(material.password) is not str or not material.username or
                            not material.password or len(material.username) > 256 or
                            any(ord(c) < 32 or ord(c) == 127 for c in material.username) or
                            material.username.casefold() in principals or lease.check() is not None):
                        raise SecurityError('Pinned distinct identity probe credentials are unavailable')
                    principals.add(material.username.casefold())
                    leases.append(lease)
                    materials[role] = material
                proof = deepcopy(self.reader.observe(intent, graph, run_id, credential_summary, core_summary,
                                                      network_summary, monitoring_summary, materials))
                for lease in leases:
                    if lease.check() is not None:
                        raise SecurityError('Identity probe credential revision changed')
                validate_evidence(proof, intent, graph, run_id, cluster_uuid, credential_summary, core_summary,
                                  network_summary, monitoring_summary)
                return proof
        except Exception:
            raise SecurityError('Independent identity/security observation is not proven') from None


class SecurityVerifier:
    def __init__(self, observer, pe_probe, dependencies_for_run, other):
        self.observer, self.pe_probe, self.dependencies_for_run, self.other = observer, pe_probe, dependencies_for_run, other

    def verify(self, intent, graph, run_id, step_id):
        if step_id != 'identity_security':
            return self.other.verify(intent, graph, run_id, step_id)
        from deployment_controller import Verification
        dependencies = deepcopy(self.dependencies_for_run(run_id))
        proof = deepcopy(self.observer.observe(intent, graph, run_id, *dependencies))
        pe = self.pe_probe.observe(intent, graph, credential_ref=dependencies[0]['artifact']['accounts']['pe']['desired'],
            lifecycle_artifact=plans.canonical_json(dependencies[0]['artifact']).encode())
        validate_evidence(proof, intent, graph, run_id, pe.cluster_uuid, *dependencies, self.pe_probe.clock())
        return Verification(run_id, step_id, proof.input_sha256, 'security:'+uuid.uuid4().hex, pe, security=proof)


class SecurityReconciler:
    def __init__(self, observer, other):
        self.observer, self.other = observer, other

    @contextmanager
    def inspect(self, request, record):
        with self.other.inspect(request, record) as lease:
            proof = lease.evidence
            if request.action == 'resume' and any(s.step_id == 'identity_security' for s in proof.verified_steps):
                dependencies = [record['steps'][sid]['evidence'][key] for sid, key in
                    [('credentials', 'credentials'), ('core_baseline', 'core'), ('network_baseline', 'network'), ('monitoring', 'monitoring')]]
                evidence = deepcopy(self.observer.observe(record['intent'], record['graph'], record['id'], *deepcopy(dependencies)))
                bind(record, evidence, None, request.started_at)
                proof = replace(proof, verified_steps=tuple(replace(s, security=evidence)
                    if s.step_id == 'identity_security' else s for s in proof.verified_steps))

            class Lease:
                evidence = proof

                def check(self):
                    return lease.check()

            yield Lease()
