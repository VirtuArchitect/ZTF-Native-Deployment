"""B13 independent monitoring acceptance; manual controls remain manual."""
from contextlib import contextmanager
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
import deployment_network as network
from deployment_approvals import _instant

CONTRACT = 'deployment-monitoring-baseline.v1'
MANUAL = ('smtp', 'alert_email_contacts', 'snmpv3', 'syslog')


class MonitoringError(ValueError):
    pass


def _text(value, pattern=r'[A-Za-z0-9][A-Za-z0-9_.-]{0,252}'):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _port(value):
    return type(value) is int and 1 <= value <= 65535


def _values(control, value):
    """Closed, secret-free desired settings; no vendor defaults or coercion."""
    if type(value) is not dict:
        return False
    email = r'[A-Za-z0-9_.+-]{1,64}@[A-Za-z0-9][A-Za-z0-9.-]{0,252}'
    if control == 'smtp':
        return (set(value) == {'server', 'port', 'security', 'sender', 'authentication_required'} and
                _text(value['server']) and _port(value['port']) and value['security'] in {'tls', 'starttls'} and
                _text(value['sender'], email) and value['authentication_required'] is True)
    if control == 'alert_email_contacts':
        contacts = value.get('contacts')
        return (set(value) == {'contacts'} and type(contacts) is list and 1 <= len(contacts) <= 32 and
                all(_text(c, email) for c in contacts) and len(set(contacts)) == len(contacts))
    if control == 'snmpv3':
        return (set(value) == {'username', 'security_level', 'auth_protocol', 'privacy_protocol', 'receiver', 'port'} and
                _text(value['username'], plans.IDENTIFIER) and len(value['username']) <= 64 and
                value['security_level'] == 'authPriv' and value['auth_protocol'] == 'SHA256' and
                value['privacy_protocol'] == 'AES128' and _text(value['receiver']) and _port(value['port']))
    if control == 'syslog':
        return (set(value) == {'server', 'port', 'protocol', 'severity'} and _text(value['server']) and
                _port(value['port']) and value['protocol'] == 'tls' and
                value['severity'] in {'debug', 'info', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency'})
    return control == 'ncc_health_check' and value == {}


def parse_artifact(data, intent, graph, credential_summary, run_id, cluster_uuid):
    try:
        refs = credentials.desired_refs(credential_summary, intent, graph, run_id, cluster_uuid)
        binding = next(b for b in intent['configuration_bindings'] if b['id'] == 'monitoring')
        if (plans.validate_graph(graph, intent) or type(data) is not bytes or len(data) > 65536 or
                hashlib.sha256(data).hexdigest() != binding['sha256']):
            raise ValueError()
        config = json.loads(data.decode('utf-8'), object_pairs_hook=core._unique)
        if (type(config) is not dict or set(config) != {'ztf_orchestrator', 'target', 'plan'} or
                plans.canonical_json(config).encode() != data or config['ztf_orchestrator'] != {
                    'workflow_family': 'post_foundation', 'execution_mode': 'orchestrator_managed_plan'} or
                config['target'] != {'prism_element_ip': intent['targets']['cluster']['virtual_ip'],
                    'cluster_name': intent['targets']['cluster']['name'],
                    'prism_central_ip': intent['targets']['prism_central']['ip'],
                    'pe_credential': refs['pe']['name'], 'cvm_credential': refs['cluster']['name'], 'pc_credential': refs['pc']['name']}):
            raise ValueError()
        plan = config['plan']
        if (type(plan) is not dict or set(plan) != {'workflow', 'operations'} or plan['workflow'] != 'pe-monitoring-baseline' or
                type(plan['operations']) is not list or len(plan['operations']) != 5):
            raise ValueError()
        seen = set()
        for op in plan['operations']:
            if (type(op) is not dict or set(op) != {'id', 'mode', 'reviewed', 'values'} or
                    op['id'] not in (*MANUAL, 'ncc_health_check') or op['id'] in seen or
                    op['mode'] != ('manual' if op['id'] in MANUAL else 'evidence') or
                    type(op['reviewed']) is not bool or not _values(op['id'], op['values'])):
                raise ValueError()
            seen.add(op['id'])
        return config
    except Exception:
        raise MonitoringError('Approved monitoring artifact is invalid') from None


@dataclass(frozen=True)
class MonitoringEvidence:
    run_id: str
    plan_id: str
    input_sha256: str
    cluster_uuid: str
    observed_at: str
    active_references_sha256: str
    core_input_sha256: str
    network_input_sha256: str
    network_ids: dict
    artifact: bytes = field(repr=False)
    settings: dict = field(repr=False)
    ncc_version: str
    ncc_report_sha256: str
    ncc_completed_at: str
    ncc_passed: bool
    secret_configuration_verified: bool


def validate_evidence(proof, intent, graph, run_id, cluster_uuid, credential_summary, core_summary, network_summary,
                      now=None, since=None):
    if type(proof) is not MonitoringEvidence:
        raise MonitoringError('Independent typed monitoring evidence is required')
    network.validate_evidence(network.from_summary(network_summary), intent, graph, run_id, cluster_uuid,
                              credential_summary, core_summary)
    step = next(s for s in graph['steps'] if s['id'] == 'monitoring')
    if (proof.run_id != run_id or proof.plan_id != graph['plan_id'] or proof.cluster_uuid != cluster_uuid or
            proof.input_sha256 != step['input_sha256'] or proof.core_input_sha256 != core_summary['inputSha256'] or
            proof.network_input_sha256 != network_summary['inputSha256'] or
            type(proof.network_ids) is not dict or proof.network_ids != {n['name']: n['uuid'] for n in network_summary['networks']} or
            proof.active_references_sha256 != core.refs_digest(credential_summary, intent, graph, run_id, cluster_uuid)):
        raise MonitoringError('Monitoring evidence is outside the verified deployment scope')
    config = parse_artifact(proof.artifact, intent, graph, credential_summary, run_id, cluster_uuid)
    expected = {op['id']: op['values'] for op in config['plan']['operations'] if op['id'] in MANUAL}
    if (type(proof.settings) is not dict or plans.canonical_json(proof.settings) != plans.canonical_json(expected) or
            proof.secret_configuration_verified is not True or proof.ncc_passed is not True or
            proof.ncc_version != intent['software']['ncc'] or not _text(proof.ncc_report_sha256, r'[a-f0-9]{64}')):
        raise MonitoringError('Monitoring settings, protected configuration or NCC acceptance is unproven')
    observed, completed = _instant(proof.observed_at), _instant(proof.ncc_completed_at)
    if (completed > observed or observed-completed > timedelta(minutes=5) or
            (now is not None and (observed > now or now-observed > timedelta(minutes=5))) or
            (since is not None and min(observed, completed) < _instant(since))):
        raise MonitoringError('Monitoring or NCC evidence is stale')
    return {'contract': CONTRACT, 'runId': run_id, 'planId': proof.plan_id, 'inputSha256': proof.input_sha256,
            'clusterUuid': cluster_uuid, 'observedAt': proof.observed_at,
            'activeReferencesSha256': proof.active_references_sha256, 'coreInputSha256': proof.core_input_sha256,
            'networkInputSha256': proof.network_input_sha256, 'networkIds': deepcopy(proof.network_ids),
            'artifact': config, 'settings': deepcopy(proof.settings), 'nccVersion': proof.ncc_version,
            'nccReportSha256': proof.ncc_report_sha256, 'nccCompletedAt': proof.ncc_completed_at,
            'nccPassed': proof.ncc_passed, 'secretConfigurationVerified': proof.secret_configuration_verified}


def bind(record, proof, now, since):
    return validate_evidence(proof, record['intent'], record['graph'], record['id'], record['formedClusterUuid'],
        record['steps']['credentials']['evidence']['credentials'], record['steps']['core_baseline']['evidence']['core'],
        record['steps']['network_baseline']['evidence']['network'], now, since)


def from_summary(s):
    keys = {'contract', 'runId', 'planId', 'inputSha256', 'clusterUuid', 'observedAt', 'activeReferencesSha256',
            'coreInputSha256', 'networkInputSha256', 'networkIds', 'artifact', 'settings', 'nccVersion',
            'nccReportSha256', 'nccCompletedAt', 'nccPassed', 'secretConfigurationVerified'}
    if type(s) is not dict or set(s) != keys or s['contract'] != CONTRACT:
        raise MonitoringError('Stored monitoring evidence is invalid')
    return MonitoringEvidence(s['runId'], s['planId'], s['inputSha256'], s['clusterUuid'], s['observedAt'],
        s['activeReferencesSha256'], s['coreInputSha256'], s['networkInputSha256'], deepcopy(s['networkIds']),
        plans.canonical_json(s['artifact']).encode(), deepcopy(s['settings']), s['nccVersion'], s['nccReportSha256'],
        s['nccCompletedAt'], s['nccPassed'], s['secretConfigurationVerified'])


class MonitoringVerifier:
    def __init__(self, observer, pe_probe, dependencies_for_run, other):
        self.observer, self.pe_probe, self.dependencies_for_run, self.other = observer, pe_probe, dependencies_for_run, other

    def verify(self, intent, graph, run_id, step_id):
        if step_id != 'monitoring':
            return self.other.verify(intent, graph, run_id, step_id)
        from deployment_controller import Verification
        credential_summary, core_summary, network_summary = deepcopy(self.dependencies_for_run(run_id))
        proof = deepcopy(self.observer.observe(intent, graph, run_id, credential_summary, core_summary, network_summary))
        pe = self.pe_probe.observe(intent, graph,
            credential_ref=credential_summary['artifact']['accounts']['pe']['desired'],
            lifecycle_artifact=plans.canonical_json(credential_summary['artifact']).encode())
        validate_evidence(proof, intent, graph, run_id, pe.cluster_uuid, credential_summary, core_summary,
                          network_summary, self.pe_probe.clock())
        return Verification(run_id, step_id, proof.input_sha256, 'monitoring:'+uuid.uuid4().hex, pe, monitoring=proof)


class MonitoringReconciler:
    def __init__(self, observer, other):
        self.observer, self.other = observer, other

    @contextmanager
    def inspect(self, request, record):
        with self.other.inspect(request, record) as lease:
            proof = lease.evidence
            if request.action == 'resume' and any(s.step_id == 'monitoring' for s in proof.verified_steps):
                dependencies = [record['steps'][sid]['evidence'][key] for sid, key in
                    [('credentials', 'credentials'), ('core_baseline', 'core'), ('network_baseline', 'network')]]
                evidence = deepcopy(self.observer.observe(record['intent'], record['graph'], record['id'], *deepcopy(dependencies)))
                validate_evidence(evidence, record['intent'], record['graph'], record['id'], record['formedClusterUuid'],
                                  *dependencies, since=request.started_at)
                proof = replace(proof, verified_steps=tuple(replace(s, monitoring=evidence)
                    if s.step_id == 'monitoring' else s for s in proof.verified_steps))

            class Lease:
                evidence = proof

                def check(self):
                    return lease.check()

            yield Lease()
