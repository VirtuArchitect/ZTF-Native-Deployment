"""B16 independent three-node hardware/OOB evidence; no live adapter or writes."""
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from dataclasses import asdict, dataclass, field, replace
from datetime import timedelta
import hashlib
import json
import re
import ssl
import uuid

import deployment_certificates as certificates
import deployment_core as core
import deployment_credentials as credentials
import deployment_intent as plans
from deployment_approvals import _instant, _iso

CONTRACT = 'deployment-hardware-oob.v1'
ADAPTER_CONTRACT = 'hardware-oob-readback.v1'


class HardwareError(ValueError):
    pass


def parse_artifact(data, intent, graph, credential_summary, run_id, cluster_uuid):
    try:
        refs = credentials.desired_refs(credential_summary, intent, graph, run_id, cluster_uuid)
        binding = next(b for b in intent['configuration_bindings'] if b['id'] == 'hardware')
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
        if (type(plan) is not dict or set(plan) != {'workflow', 'operations'} or plan['workflow'] != 'hardware-out-of-band-baseline' or
                type(plan['operations']) is not list or len(plan['operations']) != 1):
            raise ValueError()
        op = plan['operations'][0]
        if (type(op) is not dict or set(op) != {'id', 'mode', 'reviewed', 'values'} or op['id'] != 'hardware_inventory_evidence' or
                op['mode'] != 'evidence' or type(op['reviewed']) is not bool):
            raise ValueError()
        policy = op['values']
        if (type(policy) is not dict or set(policy) != {'adapter_contract', 'trust_bundle', 'minimum_tls', 'boot_mode', 'secure_boot_required', 'nodes'} or
                policy['adapter_contract'] != ADAPTER_CONTRACT or policy['minimum_tls'] not in certificates.TLS_VERSIONS or
                policy['boot_mode'] not in {'UEFI', 'Legacy'} or type(policy['secure_boot_required']) is not bool or
                (policy['secure_boot_required'] and policy['boot_mode'] != 'UEFI')):
            raise ValueError()
        ref = policy['trust_bundle']
        if (type(ref) is not dict or set(ref) != {'name', 'version', 'sha256'} or any(type(ref[k]) is not str or
                len(ref[k]) > 128 or not re.fullmatch(plans.IDENTIFIER, ref[k]) or
                ref[k].casefold() in {'latest', 'current', 'default', 'active', 'stable', 'head', 'main', 'master'} for k in ('name', 'version')) or
                not certificates._digest(ref['sha256'])):
            raise ValueError()
        expected = {n['serial']: n for n in intent['targets']['cluster']['nodes']}
        nodes, seen = policy['nodes'], set()
        if type(nodes) is not list or len(nodes) != 3:
            raise ValueError()
        for n in nodes:
            if (type(n) is not dict or set(n) != {'serial', 'bmc_ip', 'host_ip', 'cvm_ip', 'bmc_credential', 'bmc_https_port',
                    'bmc_server_name', 'bmc_certificate_sha256', 'host_ssh_key_sha256'} or n['serial'] not in expected or n['serial'] in seen):
                raise ValueError()
            original = expected[n['serial']]
            if (any(n[k] != original[k] for k in ('bmc_ip', 'host_ip', 'cvm_ip')) or
                    n['bmc_credential'] != refs['bmc:'+n['serial'].casefold()] or type(n['bmc_https_port']) is not int or n['bmc_https_port'] != 443 or
                    not certificates._name(n['bmc_server_name']) or not certificates._digest(n['bmc_certificate_sha256']) or
                    n['host_ssh_key_sha256'] != credential_summary['artifact']['accounts']['hypervisor']['ssh_host_keys'][n['host_ip']]):
                raise ValueError()
            seen.add(n['serial'])
        return config
    except Exception:
        raise HardwareError('Approved hardware/OOB artifact is invalid') from None


def policy_for(config):
    return config['plan']['operations'][0]['values']


@dataclass(frozen=True)
class HardwareNode:
    serial: str
    host_serial: str
    system_uuid: str
    host_system_uuid: str
    bmc_ip: str
    host_bmc_ip: str
    host_ip: str
    cvm_ip: str
    vendor: str
    model: str
    firmware: dict = field(repr=False)
    boot_mode: str
    host_boot_mode: str
    secure_boot_enabled: bool
    host_secure_boot_enabled: bool
    power_state: str
    health: str
    pending_changes: bool
    bmc_certificate_sha256: str
    tls_version: str
    tls_verified: bool
    bmc_login_verified: bool
    host_login_verified: bool
    host_ssh_key_sha256: str
    observed_at: str


@dataclass(frozen=True)
class HardwareEvidence:
    run_id: str
    plan_id: str
    input_sha256: str
    cluster_uuid: str
    observed_at: str
    active_references_sha256: str
    certificate_input_sha256: str
    trust_sha256: str
    artifact: bytes = field(repr=False)
    nodes: tuple[HardwareNode, ...]


def validate_evidence(proof, intent, graph, run_id, cluster_uuid, credential_summary, core_summary, network_summary,
                      monitoring_summary, security_summary, certificate_summary, now=None, since=None, expected_ids=None):
    if type(proof) is not HardwareEvidence:
        raise HardwareError('Independent typed hardware/OOB evidence is required')
    certificates.validate_evidence(certificates.from_summary(certificate_summary), intent, graph, run_id, cluster_uuid,
        credential_summary, core_summary, network_summary, monitoring_summary, security_summary)
    config = parse_artifact(proof.artifact, intent, graph, credential_summary, run_id, cluster_uuid)
    policy = policy_for(config)
    step = next(s for s in graph['steps'] if s['id'] == 'hardware_oob')
    if (proof.run_id != run_id or proof.plan_id != graph['plan_id'] or proof.cluster_uuid != cluster_uuid or
            proof.input_sha256 != step['input_sha256'] or proof.certificate_input_sha256 != certificate_summary['inputSha256'] or
            proof.trust_sha256 != policy['trust_bundle']['sha256'] or
            proof.active_references_sha256 != core.refs_digest(credential_summary, intent, graph, run_id, cluster_uuid)):
        raise HardwareError('Hardware/OOB evidence is outside the verified deployment scope')
    expected = {n['serial'].casefold(): n for n in policy['nodes']}
    seen, ids = set(), {}
    observed = _instant(proof.observed_at)
    if type(proof.nodes) is not tuple or len(proof.nodes) != 3:
        raise HardwareError('All three nodes require independent hardware/OOB evidence')
    for node in proof.nodes:
        if type(node) is not HardwareNode or type(node.serial) is not str or node.serial.casefold() not in expected or node.serial.casefold() in seen:
            raise HardwareError('Hardware node identity is invalid')
        target = expected[node.serial.casefold()]
        if (type(node.host_serial) is not str or node.host_serial.casefold() != node.serial.casefold() or
                type(node.system_uuid) is not str or str(uuid.UUID(node.system_uuid)) != node.system_uuid or uuid.UUID(node.system_uuid).int == 0 or
                node.host_system_uuid != node.system_uuid or node.system_uuid in ids.values() or
                any(getattr(node, k) != target[k] for k in ('bmc_ip', 'host_ip', 'cvm_ip', 'host_ssh_key_sha256', 'bmc_certificate_sha256')) or
                node.host_bmc_ip != target['bmc_ip'] or node.vendor != intent['hardware']['vendor'] or node.model != intent['hardware']['model'] or
                type(node.firmware) is not dict or plans.canonical_json(node.firmware) != plans.canonical_json(intent['hardware']['firmware']) or
                node.boot_mode != policy['boot_mode'] or node.host_boot_mode != policy['boot_mode'] or
                type(node.secure_boot_enabled) is not bool or type(node.host_secure_boot_enabled) is not bool or
                node.secure_boot_enabled != policy['secure_boot_required'] or node.host_secure_boot_enabled != policy['secure_boot_required'] or
                node.power_state != 'On' or node.health != 'OK' or node.pending_changes is not False or
                node.tls_version not in certificates.TLS_VERSIONS or
                certificates.TLS_VERSIONS[node.tls_version] < certificates.TLS_VERSIONS[policy['minimum_tls']] or
                any(v is not True for v in (node.tls_verified, node.bmc_login_verified, node.host_login_verified))):
            raise HardwareError('Hardware identity, firmware, trust, health or active boot policy differs from approved intent')
        at = _instant(node.observed_at)
        if at > observed or observed-at > timedelta(minutes=5) or (since is not None and at < _instant(since)):
            raise HardwareError('Hardware node evidence is stale')
        seen.add(node.serial.casefold())
        ids[node.serial.casefold()] = node.system_uuid
    if expected_ids is not None and ids != expected_ids:
        raise HardwareError('Hardware system UUID continuity is not proven')
    if ((now is not None and (observed > now or now-observed > timedelta(minutes=5))) or
            (since is not None and observed < _instant(since))):
        raise HardwareError('Hardware/OOB evidence is stale')
    return {'contract': CONTRACT, 'runId': run_id, 'planId': proof.plan_id, 'inputSha256': proof.input_sha256,
        'clusterUuid': cluster_uuid, 'observedAt': proof.observed_at, 'activeReferencesSha256': proof.active_references_sha256,
        'certificateInputSha256': proof.certificate_input_sha256, 'trustSha256': proof.trust_sha256,
        'artifact': config, 'nodes': [asdict(n) for n in proof.nodes]}


def bind(record, proof, now, since):
    deps = [record['steps'][sid]['evidence'][key] for sid, key in [('credentials', 'credentials'), ('core_baseline', 'core'),
        ('network_baseline', 'network'), ('monitoring', 'monitoring'), ('identity_security', 'security'), ('certificates', 'certificates')]]
    summary = validate_evidence(proof, record['intent'], record['graph'], record['id'], record['formedClusterUuid'],
        *deps, now, since, record.get('formedHardwareIds'))
    record['formedHardwareIds'] = {n.serial.casefold(): n.system_uuid for n in proof.nodes}
    return summary


def from_summary(s):
    if (type(s) is not dict or set(s) != {'contract', 'runId', 'planId', 'inputSha256', 'clusterUuid', 'observedAt',
            'activeReferencesSha256', 'certificateInputSha256', 'trustSha256', 'artifact', 'nodes'} or s['contract'] != CONTRACT):
        raise HardwareError('Stored hardware/OOB evidence is invalid')
    return HardwareEvidence(s['runId'], s['planId'], s['inputSha256'], s['clusterUuid'], s['observedAt'],
        s['activeReferencesSha256'], s['certificateInputSha256'], s['trustSha256'], plans.canonical_json(s['artifact']).encode(),
        tuple(HardwareNode(**n) for n in s['nodes']))


class HardwareProbe:
    """Only pinned secret/trust leases and a trusted read-only platform reader.

    read_node(node, bmc_material, host_material, tls_context, policy) must check
    the frozen BMC IP/HTTPS port/SNI/leaf before authentication and the B10 host
    SSH pin before SSH authentication. It may only read inventory/status; no
    jobs, power, resets, account, firmware or BIOS writes. No live reader exists.
    """
    def __init__(self, secrets, trust_store, reader, configurations, clock):
        self.secrets, self.trust_store, self.reader = secrets, trust_store, reader
        self.configurations, self.clock = configurations, clock

    def observe(self, intent, graph, run_id, *dependencies):
        try:
            intent, graph, dependencies = deepcopy((intent, graph, dependencies))
            cs, cp, ns, ms, ss, ct = dependencies
            certificates.validate_evidence(certificates.from_summary(ct), intent, graph, run_id, cs['clusterUuid'], cs, cp, ns, ms, ss)
            data = self.configurations('hardware')
            policy = policy_for(parse_artifact(data, intent, graph, cs, run_id, cs['clusterUuid']))
            refs = credentials.desired_refs(cs, intent, graph, run_id, cs['clusterUuid'])
            with ExitStack() as stack:
                ref = policy['trust_bundle']
                trust = stack.enter_context(self.trust_store.acquire(ref['name'], ref['version']))
                material = trust.material
                context = certificates.validate_trust(material, ref, policy['minimum_tls'])
                if trust.check() is not None:
                    raise HardwareError('Hardware trust lease is unavailable')
                anchors = context.get_ca_certs(binary_form=True)
                leases, materials = {}, {}
                for key in ['hypervisor']+['bmc:'+n['serial'].casefold() for n in policy['nodes']]:
                    r = refs[key]
                    lease = stack.enter_context(self.secrets.acquire(r['name'], r['version']))
                    secret = lease.credential
                    if (type(secret) is not credentials.SecretMaterial or secret.name != r['name'] or secret.revision != r['version'] or
                            type(secret.username) is not str or not 1 <= len(secret.username) <= 256 or
                            any(ord(c) < 32 or ord(c) == 127 for c in secret.username) or type(secret.password) is not str or not secret.password or
                            (key == 'hypervisor' and secret.username != 'root') or lease.check() is not None):
                        raise HardwareError('Pinned hardware/host credentials are unavailable')
                    leases[key] = lease
                    materials[key] = secret
                nodes = []
                for node in policy['nodes']:
                    nodes.append(deepcopy(self.reader.read_node(deepcopy(node), materials['bmc:'+node['serial'].casefold()],
                        materials['hypervisor'], context, deepcopy(policy))))
                    if (context.verify_mode != ssl.CERT_REQUIRED or context.check_hostname is not True or
                            context.hostname_checks_common_name is not False or
                            context.minimum_version != certificates.TLS_VERSIONS[policy['minimum_tls']] or
                            context.maximum_version != ssl.TLSVersion.TLSv1_3 or context.get_ca_certs(binary_form=True) != anchors):
                        raise HardwareError('Hardware reader weakened TLS verification')
                for key, lease in leases.items():
                    if lease.check() is not None or lease.credential != materials[key]:
                        raise HardwareError('Hardware credential revision changed')
                if trust.check() is not None or trust.material != material:
                    raise HardwareError('Hardware trust lease changed')
                proof = HardwareEvidence(run_id, graph['plan_id'], next(s['input_sha256'] for s in graph['steps'] if s['id'] == 'hardware_oob'),
                    cs['clusterUuid'], _iso(self.clock()), core.refs_digest(cs, intent, graph, run_id, cs['clusterUuid']),
                    ct['inputSha256'], ref['sha256'], data, tuple(nodes))
                validate_evidence(proof, intent, graph, run_id, cs['clusterUuid'], *dependencies, self.clock())
                return proof
        except Exception:
            raise HardwareError('Independent hardware/OOB observation is not proven') from None


class HardwareVerifier:
    def __init__(self, observer, pe_probe, dependencies_for_run, other):
        self.observer, self.pe_probe, self.dependencies_for_run, self.other = observer, pe_probe, dependencies_for_run, other
    def verify(self, intent, graph, run_id, step_id):
        if step_id != 'hardware_oob':
            return self.other.verify(intent, graph, run_id, step_id)
        from deployment_controller import Verification
        deps = deepcopy(self.dependencies_for_run(run_id))
        proof = deepcopy(self.observer.observe(intent, graph, run_id, *deps))
        pe = self.pe_probe.observe(intent, graph, credential_ref=deps[0]['artifact']['accounts']['pe']['desired'],
            lifecycle_artifact=plans.canonical_json(deps[0]['artifact']).encode())
        validate_evidence(proof, intent, graph, run_id, pe.cluster_uuid, *deps, self.pe_probe.clock())
        return Verification(run_id, step_id, proof.input_sha256, 'hardware:'+uuid.uuid4().hex, pe, hardware=proof)


class HardwareReconciler:
    def __init__(self, observer, other):
        self.observer, self.other = observer, other
    @contextmanager
    def inspect(self, request, record):
        with self.other.inspect(request, record) as lease:
            proof = lease.evidence
            if request.action == 'resume' and any(s.step_id == 'hardware_oob' for s in proof.verified_steps):
                deps = [record['steps'][sid]['evidence'][key] for sid, key in [('credentials', 'credentials'), ('core_baseline', 'core'),
                    ('network_baseline', 'network'), ('monitoring', 'monitoring'), ('identity_security', 'security'), ('certificates', 'certificates')]]
                evidence = deepcopy(self.observer.observe(record['intent'], record['graph'], record['id'], *deepcopy(deps)))
                validate_evidence(evidence, record['intent'], record['graph'], record['id'], record['formedClusterUuid'],
                    *deps, since=request.started_at, expected_ids=record.get('formedHardwareIds'))
                proof = replace(proof, verified_steps=tuple(replace(s, hardware=evidence) if s.step_id == 'hardware_oob' else s
                                                         for s in proof.verified_steps))
            class Lease:
                evidence = proof
                def check(self):
                    return lease.check()
            yield Lease()
