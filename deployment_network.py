"""B12 VLAN baseline and verified existing attachment; no live observer installed."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, dataclass, field, replace
from datetime import timedelta
import hashlib
import json
import re
import uuid

import deployment_core as core
import deployment_credentials as credentials
import deployment_intent as plans
from deployment_approvals import _instant

CONTRACT = 'deployment-network-baseline.v1'
MAX_ARTIFACT = 65536


class NetworkError(ValueError):
    pass


def parse_artifact(data, intent, graph, credential_summary, run_id, cluster_uuid):
    """Closed JSON subset of pe-network-baseline; topology is verify-only."""
    try:
        refs = credentials.desired_refs(credential_summary, intent, graph, run_id, cluster_uuid)
        binding = next(b for b in intent['configuration_bindings'] if b['id'] == 'network')
        if (plans.validate_graph(graph, intent) or type(data) is not bytes or len(data) > MAX_ARTIFACT or
                hashlib.sha256(data).hexdigest() != binding['sha256']):
            raise ValueError()
        config = json.loads(data.decode('utf-8'), object_pairs_hook=core._unique)
        if (type(config) is not dict or set(config) != {'ztf_orchestrator', 'target', 'plan', 'attachment'} or
                plans.canonical_json(config).encode() != data or config['ztf_orchestrator'] != {
                    'workflow_family': 'post_foundation', 'execution_mode': 'orchestrator_managed_plan'} or
                config['target'] != {'prism_element_ip': intent['targets']['cluster']['virtual_ip'],
                    'cluster_name': intent['targets']['cluster']['name'],
                    'prism_central_ip': intent['targets']['prism_central']['ip'],
                    'pe_credential': refs['pe']['name'], 'cvm_credential': refs['cluster']['name'],
                    'pc_credential': refs['pc']['name']}):
            raise ValueError()
        plan = config['plan']
        if set(plan) != {'workflow', 'operations'} or plan['workflow'] != 'pe-network-baseline' or type(plan['operations']) is not list or len(plan['operations']) != 1:
            raise ValueError()
        operation = plan['operations'][0]
        if (set(operation) != {'id', 'mode', 'reviewed', 'values'} or operation['id'] != 'vm_networks' or
                operation['mode'] != 'apply' or type(operation['reviewed']) is not bool or set(operation['values']) != {'networks'}):
            raise ValueError()
        networks = operation['values']['networks']
        if type(networks) is not list or not 1 <= len(networks) <= 64:
            raise ValueError()
        names, vlans = set(), set()
        for network in networks:
            if (type(network) is not dict or set(network) != {'name', 'subnet_type', 'vlan_id'} or
                    type(network['name']) is not str or not re.fullmatch(plans.IDENTIFIER, network['name']) or
                    len(network['name']) > 128 or network['name'] in names or network['subnet_type'] != 'VLAN' or
                    type(network['vlan_id']) is not int or not 1 <= network['vlan_id'] <= 4094 or network['vlan_id'] in vlans):
                raise ValueError()
            names.add(network['name'])
            vlans.add(network['vlan_id'])
        attachment = config['attachment']
        if (type(attachment) is not dict or set(attachment) != {'bridge', 'mtu', 'bond_mode', 'uplinks'} or
                attachment['bridge'] != 'br0' or type(attachment['mtu']) is not int or not 1500 <= attachment['mtu'] <= 9216 or
                attachment['bond_mode'] not in {'active-backup', 'balance-slb'} or
                type(attachment['uplinks']) is not list or len(attachment['uplinks']) != 3):
            raise ValueError()
        hosts = set()
        for uplink in attachment['uplinks']:
            if type(uplink) is not dict or set(uplink) != {'host_ip', 'interfaces'} or uplink['host_ip'] in hosts:
                raise ValueError()
            interfaces = uplink['interfaces']
            if (type(interfaces) is not list or not 2 <= len(interfaces) <= 8 or len(set(interfaces)) != len(interfaces) or
                    any(type(i) is not str or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,63}', i) for i in interfaces)):
                raise ValueError()
            hosts.add(uplink['host_ip'])
        if hosts != {n['host_ip'] for n in intent['targets']['cluster']['nodes']}:
            raise ValueError()
        return config
    except Exception:
        raise NetworkError('Approved network baseline artifact is invalid') from None


@dataclass(frozen=True)
class VMNetwork:
    uuid: str
    name: str
    subnet_type: str
    vlan_id: int
    bridge: str
    ipam_enabled: bool


@dataclass(frozen=True)
class HostAttachment:
    host_ip: str
    bridge: str
    mtu: int
    bond_mode: str
    interfaces: tuple[str, ...]
    links_up: bool
    management_reachable: bool


@dataclass(frozen=True)
class NetworkEvidence:
    run_id: str
    plan_id: str
    input_sha256: str
    cluster_uuid: str
    observed_at: str
    active_references_sha256: str
    core_input_sha256: str
    artifact: bytes = field(repr=False)
    networks: tuple[VMNetwork, ...]
    hosts: tuple[HostAttachment, ...]


def validate_evidence(proof, intent, graph, run_id, cluster_uuid, credential_summary, core_summary, now=None, since=None,
                      expected_network_ids=None):
    if type(proof) is not NetworkEvidence:
        raise NetworkError('Independent typed network evidence is required')
    core.validate_evidence(core.from_summary(core_summary), intent, graph, run_id, cluster_uuid, credential_summary)
    step = next(s for s in graph['steps'] if s['id'] == 'network_baseline')
    if (proof.run_id != run_id or proof.plan_id != graph['plan_id'] or proof.cluster_uuid != cluster_uuid or
            proof.input_sha256 != step['input_sha256'] or proof.core_input_sha256 != core_summary['inputSha256'] or
            proof.active_references_sha256 != core.refs_digest(credential_summary, intent, graph, run_id, cluster_uuid)):
        raise NetworkError('Network evidence is outside the verified deployment scope')
    config = parse_artifact(proof.artifact, intent, graph, credential_summary, run_id, cluster_uuid)
    expected = {n['name']: n for n in config['plan']['operations'][0]['values']['networks']}
    if type(proof.networks) is not tuple or len(proof.networks) != len(expected):
        raise NetworkError('Every managed VLAN network requires read-back')
    names, ids = set(), set()
    for network in proof.networks:
        if type(network) is not VMNetwork or network.name not in expected or network.name in names:
            raise NetworkError('Managed network identity is invalid')
        desired = expected[network.name]
        if (type(network.uuid) is not str or str(uuid.UUID(network.uuid)) != network.uuid or uuid.UUID(network.uuid).int == 0 or
                network.uuid in ids or network.subnet_type != 'VLAN' or type(network.vlan_id) is not int or
                network.vlan_id != desired['vlan_id'] or network.bridge != config['attachment']['bridge'] or network.ipam_enabled is not False):
            raise NetworkError('Managed VLAN or attachment differs from approved intent')
        names.add(network.name)
        ids.add(network.uuid)
    observed_ids = {n.name: n.uuid for n in proof.networks}
    if expected_network_ids is not None and observed_ids != expected_network_ids:
        raise NetworkError('Managed network UUID continuity is not proven')
    attachment = config['attachment']
    expected_hosts = {u['host_ip']: u['interfaces'] for u in attachment['uplinks']}
    if type(proof.hosts) is not tuple or len(proof.hosts) != 3:
        raise NetworkError('All three hosts require attachment evidence')
    seen = set()
    for host in proof.hosts:
        if (type(host) is not HostAttachment or host.host_ip not in expected_hosts or host.host_ip in seen or
                host.bridge != attachment['bridge'] or type(host.mtu) is not int or host.mtu != attachment['mtu'] or
                host.bond_mode != attachment['bond_mode'] or type(host.interfaces) is not tuple or
                sorted(host.interfaces) != sorted(expected_hosts[host.host_ip]) or host.links_up is not True or
                host.management_reachable is not True):
            raise NetworkError('Existing host attachment or management continuity is unproven')
        seen.add(host.host_ip)
    observed = _instant(proof.observed_at)
    if ((now is not None and (observed > now or now-observed > timedelta(minutes=5))) or
            (since is not None and observed < _instant(since))):
        raise NetworkError('Network evidence is stale')
    return {'contract': CONTRACT, 'runId': run_id, 'planId': proof.plan_id, 'inputSha256': proof.input_sha256,
            'clusterUuid': cluster_uuid, 'observedAt': proof.observed_at, 'activeReferencesSha256': proof.active_references_sha256,
            'coreInputSha256': proof.core_input_sha256, 'artifact': config,
            'networks': [asdict(n) for n in proof.networks], 'hosts': [asdict(h) for h in proof.hosts]}


def bind(record, proof, now, since):
    summary = validate_evidence(proof, record['intent'], record['graph'], record['id'], record['formedClusterUuid'],
        record['steps']['credentials']['evidence']['credentials'], record['steps']['core_baseline']['evidence']['core'],
        now, since, record.get('formedNetworkIds'))
    record['formedNetworkIds'] = {n.name: n.uuid for n in proof.networks}
    return summary


def from_summary(summary):
    if (type(summary) is not dict or set(summary) != {'contract', 'runId', 'planId', 'inputSha256', 'clusterUuid',
            'observedAt', 'activeReferencesSha256', 'coreInputSha256', 'artifact', 'networks', 'hosts'} or summary['contract'] != CONTRACT):
        raise NetworkError('Stored network evidence is invalid')
    hosts = [dict(h, interfaces=tuple(h['interfaces'])) for h in summary['hosts']]
    return NetworkEvidence(summary['runId'], summary['planId'], summary['inputSha256'], summary['clusterUuid'],
        summary['observedAt'], summary['activeReferencesSha256'], summary['coreInputSha256'],
        plans.canonical_json(summary['artifact']).encode(), tuple(VMNetwork(**n) for n in summary['networks']),
        tuple(HostAttachment(**h) for h in hosts))


class NetworkVerifier:
    def __init__(self, observer, pe_probe, dependencies_for_run, other):
        self.observer, self.pe_probe, self.dependencies_for_run, self.other = observer, pe_probe, dependencies_for_run, other

    def verify(self, intent, graph, run_id, step_id):
        if step_id != 'network_baseline':
            return self.other.verify(intent, graph, run_id, step_id)
        from deployment_controller import Verification
        credential_summary, core_summary = deepcopy(self.dependencies_for_run(run_id))
        proof = deepcopy(self.observer.observe(intent, graph, run_id, credential_summary, core_summary))
        pe = self.pe_probe.observe(intent, graph,
            credential_ref=credential_summary['artifact']['accounts']['pe']['desired'],
            lifecycle_artifact=plans.canonical_json(credential_summary['artifact']).encode())
        validate_evidence(proof, intent, graph, run_id, pe.cluster_uuid, credential_summary, core_summary, self.pe_probe.clock())
        return Verification(run_id, step_id, proof.input_sha256, 'network:'+uuid.uuid4().hex, pe, None, None, proof)


class NetworkReconciler:
    def __init__(self, observer, other):
        self.observer, self.other = observer, other

    @contextmanager
    def inspect(self, request, record):
        with self.other.inspect(request, record) as lease:
            proof = lease.evidence
            if request.action == 'resume' and any(s.step_id == 'network_baseline' for s in proof.verified_steps):
                credential_summary = record['steps']['credentials']['evidence']['credentials']
                core_summary = record['steps']['core_baseline']['evidence']['core']
                evidence = deepcopy(self.observer.observe(record['intent'], record['graph'], record['id'],
                                                         deepcopy(credential_summary), deepcopy(core_summary)))
                validate_evidence(evidence, record['intent'], record['graph'], record['id'], record['formedClusterUuid'],
                                  credential_summary, core_summary, since=request.started_at,
                                  expected_network_ids=record.get('formedNetworkIds'))
                proof = replace(proof, verified_steps=tuple(replace(s, network=evidence)
                    if s.step_id == 'network_baseline' else s for s in proof.verified_steps))

            class Lease:
                evidence = proof

                def check(self):
                    return lease.check()

            yield Lease()
