"""B11 strict core baseline admission and independent read-back; no live observer."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, dataclass, field, replace
from datetime import timedelta
import hashlib
import ipaddress
import json
import re
import uuid

import deployment_credentials as credentials
import deployment_intent as plans
from deployment_approvals import _instant

CONTRACT = 'deployment-core-baseline.v1'
REQUIRED = {'health_check', 'dns_servers', 'ntp_servers', 'ha_reservation', 'update_pulse'}
OPTIONAL = {'accept_eula', 'storage_containers'}
MAX_ARTIFACT = 65536
CONTAINER_FIELDS = {'name', 'replication_factor', 'advertised_capacity_gb', 'reserved_gb',
                    'compression_enabled', 'erasure_code', 'on_disk_dedup'}


class CoreError(ValueError):
    pass


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise CoreError('Duplicate core configuration fields')
        result[key] = value
    return result


def _servers(value):
    if type(value) is not list or not 1 <= len(value) <= 16 or len(set(value)) != len(value):
        raise CoreError('Explicit unique server addresses are required')
    for server in value:
        if type(server) is not str or len(server) > 253 or server != server.lower():
            raise CoreError('Invalid server address')
        try:
            address = ipaddress.IPv4Address(server)
            if address.is_unspecified or address.is_multicast or address.is_loopback or str(address) != server:
                raise CoreError('Invalid server address')
        except ipaddress.AddressValueError:
            if (re.fullmatch(r'[0-9.]+', server) or '.' not in server or
                    any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part)
                        for part in server.split('.'))):
                raise CoreError('Invalid server name')


def parse_artifact(data, intent, graph, credential_summary, run_id, cluster_uuid):
    """A closed JSON subset of the existing YAML workflow; no inferred defaults."""
    try:
        refs = credentials.desired_refs(credential_summary, intent, graph, run_id, cluster_uuid)
        binding = next(b for b in intent['configuration_bindings'] if b['id'] == 'core')
        if (plans.validate_graph(graph, intent) or type(data) is not bytes or len(data) > MAX_ARTIFACT or
                hashlib.sha256(data).hexdigest() != binding['sha256']):
            raise ValueError()
        config = json.loads(data.decode('utf-8'), object_pairs_hook=_unique)
        if (type(config) is not dict or set(config) != {'ztf_orchestrator', 'target', 'plan'} or
                plans.canonical_json(config).encode() != data or config['ztf_orchestrator'] != {
                    'workflow_family': 'post_foundation', 'execution_mode': 'orchestrator_managed_plan'}):
            raise ValueError()
        expected_target = {'prism_element_ip': intent['targets']['cluster']['virtual_ip'],
            'cluster_name': intent['targets']['cluster']['name'],
            'prism_central_ip': intent['targets']['prism_central']['ip'],
            'pe_credential': refs['pe']['name'], 'cvm_credential': refs['cluster']['name'],
            'pc_credential': refs['pc']['name']}
        if config['target'] != expected_target or set(config['plan']) != {'workflow', 'operations'} or config['plan']['workflow'] != 'post-foundation-baseline':
            raise ValueError()
        operations = config['plan']['operations']
        if type(operations) is not list or not len(REQUIRED) <= len(operations) <= len(REQUIRED | OPTIONAL):
            raise ValueError()
        seen = set()
        for operation in operations:
            if type(operation) is not dict or set(operation) != {'id', 'mode', 'reviewed', 'values'}:
                raise ValueError()
            key, values = operation['id'], operation['values']
            if key not in REQUIRED | OPTIONAL or key in seen or type(values) is not dict or type(operation['reviewed']) is not bool:
                raise ValueError()
            if operation['mode'] != ('evidence' if key == 'health_check' else 'apply'):
                raise ValueError()
            seen.add(key)
            if key == 'health_check' and values != {}:
                raise ValueError()
            elif key in {'dns_servers', 'ntp_servers'}:
                if set(values) != {'servers'}:
                    raise ValueError()
                _servers(values['servers'])
            elif key == 'update_pulse':
                if set(values) != {'enabled'} or type(values['enabled']) is not bool:
                    raise ValueError()
            elif key == 'ha_reservation':
                if (set(values) != {'enabled', 'host_failures'} or type(values['enabled']) is not bool or
                        type(values['host_failures']) is not int or values['host_failures'] != int(values['enabled'])):
                    raise ValueError()
            elif key == 'accept_eula':
                if (operation['reviewed'] is not True or set(values) != {'username', 'company_name', 'job_title', 'enable_pulse'} or
                        type(values['enable_pulse']) is not bool or any(type(values[k]) is not str or not 1 <= len(values[k]) <= 128 or
                        any(ord(c) < 32 or ord(c) == 127 for c in values[k]) for k in ('username', 'company_name', 'job_title'))):
                    raise ValueError()
            elif key == 'storage_containers':
                if set(values) != {'containers'} or type(values['containers']) is not list or not 1 <= len(values['containers']) <= 64:
                    raise ValueError()
                names = set()
                for container in values['containers']:
                    if (type(container) is not dict or set(container) != CONTAINER_FIELDS or
                            type(container['name']) is not str or not re.fullmatch(plans.IDENTIFIER, container['name']) or
                            len(container['name']) > 128 or container['name'] in names or
                            any(type(container[k]) is not int for k in ('replication_factor', 'advertised_capacity_gb', 'reserved_gb')) or
                            container['replication_factor'] not in {2, 3} or
                            not 0 <= container['reserved_gb'] <= container['advertised_capacity_gb'] <= 10**9 or
                            container['advertised_capacity_gb'] == 0 or type(container['compression_enabled']) is not bool or
                            container['erasure_code'] not in {'ON', 'OFF'} or container['on_disk_dedup'] not in {'ON', 'OFF'}):
                        raise ValueError()
                    names.add(container['name'])
        if not REQUIRED <= seen:
            raise ValueError()
        ops = {o['id']: o for o in operations}
        if 'accept_eula' in ops and (ops['accept_eula']['values']['enable_pulse'] != ops['update_pulse']['values']['enabled'] or
                operations.index(ops['accept_eula']) > operations.index(ops['update_pulse'])):
            raise ValueError()
        return config
    except Exception:
        raise CoreError('Approved core baseline artifact is invalid') from None


@dataclass(frozen=True)
class CoreState:
    dns_servers: tuple[str, ...]
    ntp_servers: tuple[str, ...]
    ha_enabled: bool
    host_failures: int
    pulse_enabled: bool
    eula_accepted: bool
    health_verified: bool
    containers: tuple[dict, ...] = field(repr=False)


@dataclass(frozen=True)
class CoreEvidence:
    run_id: str
    plan_id: str
    input_sha256: str
    cluster_uuid: str
    observed_at: str
    active_references_sha256: str
    artifact: bytes = field(repr=False)
    state: CoreState


def refs_digest(summary, intent, graph, run_id, cluster_uuid):
    refs = credentials.desired_refs(summary, intent, graph, run_id, cluster_uuid)
    return hashlib.sha256(plans.canonical_json(refs).encode()).hexdigest()


def validate_evidence(proof, intent, graph, run_id, cluster_uuid, credential_summary, now=None, since=None):
    if type(proof) is not CoreEvidence or type(proof.state) is not CoreState:
        raise CoreError('Independent typed core baseline evidence is required')
    step = next(s for s in graph['steps'] if s['id'] == 'core_baseline')
    if (proof.run_id != run_id or proof.plan_id != graph['plan_id'] or proof.cluster_uuid != cluster_uuid or
            proof.input_sha256 != step['input_sha256'] or proof.active_references_sha256 != refs_digest(
                credential_summary, intent, graph, run_id, cluster_uuid)):
        raise CoreError('Core evidence is outside the deployment or active credential scope')
    config = parse_artifact(proof.artifact, intent, graph, credential_summary, run_id, cluster_uuid)
    desired = {o['id']: o['values'] for o in config['plan']['operations']}
    state = proof.state
    if (type(state.dns_servers) is not tuple or type(state.ntp_servers) is not tuple or
            sorted(state.dns_servers) != sorted(desired['dns_servers']['servers']) or
            sorted(state.ntp_servers) != sorted(desired['ntp_servers']['servers']) or
            type(state.ha_enabled) is not bool or state.ha_enabled != desired['ha_reservation']['enabled'] or
            type(state.host_failures) is not int or state.host_failures != desired['ha_reservation']['host_failures'] or
            type(state.pulse_enabled) is not bool or state.pulse_enabled != desired['update_pulse']['enabled'] or
            state.eula_accepted is not True or state.health_verified is not True or type(state.containers) is not tuple or
            len(state.containers) > 128):
        raise CoreError('Core baseline differs from approved settings or health is unproven')
    expected = desired.get('storage_containers', {}).get('containers', [])
    actual = {}
    for container in state.containers:
        if type(container) is not dict or set(container) != CONTAINER_FIELDS or container['name'] in actual:
            raise CoreError('Complete unique container read-back is required')
        actual[container['name']] = container
    for container in expected:
        found = actual.get(container['name'])
        if found != container or any(type(found[k]) is not type(v) for k, v in container.items()):
            raise CoreError('Managed container differs from approved settings')
    observed = _instant(proof.observed_at)
    if ((now is not None and (observed > now or now-observed > timedelta(minutes=5))) or
            (since is not None and observed < _instant(since))):
        raise CoreError('Core baseline evidence is stale')
    state_summary = asdict(state)
    # Unmanaged containers are outside this step; retain only approved names.
    state_summary['containers'] = tuple(deepcopy(actual[c['name']]) for c in expected)
    return {'contract': CONTRACT, 'runId': run_id, 'planId': proof.plan_id, 'inputSha256': proof.input_sha256,
            'clusterUuid': cluster_uuid, 'observedAt': proof.observed_at,
            'activeReferencesSha256': proof.active_references_sha256,
            'artifact': config, 'state': state_summary}


def from_summary(summary):
    if type(summary) is not dict or set(summary) != {'contract', 'runId', 'planId', 'inputSha256', 'clusterUuid',
            'observedAt', 'activeReferencesSha256', 'artifact', 'state'} or summary['contract'] != CONTRACT:
        raise CoreError('Stored core evidence is invalid')
    state = deepcopy(summary['state'])
    for key in ('dns_servers', 'ntp_servers', 'containers'):
        state[key] = tuple(state[key])
    return CoreEvidence(summary['runId'], summary['planId'], summary['inputSha256'], summary['clusterUuid'],
        summary['observedAt'], summary['activeReferencesSha256'], plans.canonical_json(summary['artifact']).encode(), CoreState(**state))


class CoreVerifier:
    """Version-specific independent observer and B09 read-back with B10 pins."""
    def __init__(self, observer, pe_probe, credential_summary_for_run, other):
        self.observer, self.pe_probe = observer, pe_probe
        self.credential_summary_for_run, self.other = credential_summary_for_run, other

    def verify(self, intent, graph, run_id, step_id):
        if step_id != 'core_baseline':
            return self.other.verify(intent, graph, run_id, step_id)
        from deployment_controller import Verification
        summary = deepcopy(self.credential_summary_for_run(run_id))
        proof = deepcopy(self.observer.observe(intent, graph, run_id, summary))
        pe_ref = summary['artifact']['accounts']['pe']['desired']
        pe = self.pe_probe.observe(intent, graph, credential_ref=pe_ref,
                                  lifecycle_artifact=plans.canonical_json(summary['artifact']).encode())
        validate_evidence(proof, intent, graph, run_id, pe.cluster_uuid, summary, self.pe_probe.clock())
        return Verification(run_id, step_id, proof.input_sha256, 'core:'+uuid.uuid4().hex, pe, None, proof)


class CoreReconciler:
    """Read-only completion evidence inside B08 exclusion; never reapplies scripts."""
    def __init__(self, observer, other):
        self.observer, self.other = observer, other

    @contextmanager
    def inspect(self, request, record):
        with self.other.inspect(request, record) as lease:
            proof = lease.evidence
            if request.action == 'resume' and any(s.step_id == 'core_baseline' for s in proof.verified_steps):
                summary = record['steps']['credentials']['evidence']['credentials']
                evidence = deepcopy(self.observer.observe(record['intent'], record['graph'], record['id'], deepcopy(summary)))
                validate_evidence(evidence, record['intent'], record['graph'], record['id'],
                                  record['formedClusterUuid'], summary, since=request.started_at)
                proof = replace(proof, verified_steps=tuple(replace(s, core=evidence)
                    if s.step_id == 'core_baseline' else s for s in proof.verified_steps))

            class Lease:
                evidence = proof

                def check(self):
                    return lease.check()

            yield Lease()
