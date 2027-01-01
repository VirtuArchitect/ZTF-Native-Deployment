"""Synthetic monitoring policy; no vendor defaults or actual notifications."""
import json
import deployment_monitoring as monitoring
import deployment_network as network
import deployment_core as core
import deployment_credentials as credentials
from deployment_intent import canonical_json
from tests.deployment_core_fixtures import artifact_for as core_artifact, proof_for as core_proof
from tests.deployment_credential_fixtures import proof_for as credential_proof
from tests.deployment_network_fixtures import proof_for as network_proof


def artifact_for(intent):
    config = json.loads(core_artifact(intent))
    values = {
        'smtp': {'server': 'smtp.example.test', 'port': 587, 'security': 'starttls',
                 'sender': 'cluster@example.test', 'authentication_required': True},
        'alert_email_contacts': {'contacts': ['operations@example.test']},
        'snmpv3': {'username': 'monitor', 'security_level': 'authPriv', 'auth_protocol': 'SHA256',
                   'privacy_protocol': 'AES128', 'receiver': 'snmp.example.test', 'port': 162},
        'syslog': {'server': 'syslog.example.test', 'port': 6514, 'protocol': 'tls', 'severity': 'info'},
        'ncc_health_check': {}}
    config['plan'] = {'workflow': 'pe-monitoring-baseline', 'operations': [
        {'id': key, 'mode': 'manual' if key in monitoring.MANUAL else 'evidence', 'reviewed': False, 'values': value}
        for key, value in values.items()]}
    return canonical_json(config).encode()


def proof_for(intent, graph, run, now, cluster_uuid='11111111-1111-1111-1111-111111111111'):
    cs = credentials.validate_evidence(credential_proof(intent, graph, run, now), intent, graph, run, cluster_uuid)
    cp = core.validate_evidence(core_proof(intent, graph, run, now), intent, graph, run, cluster_uuid, cs)
    ns = network.validate_evidence(network_proof(intent, graph, run, now), intent, graph, run, cluster_uuid, cs, cp)
    artifact = artifact_for(intent)
    return monitoring.MonitoringEvidence(run, graph['plan_id'], next(s['input_sha256'] for s in graph['steps'] if s['id'] == 'monitoring'),
        cluster_uuid, now, core.refs_digest(cs, intent, graph, run, cluster_uuid), cp['inputSha256'], ns['inputSha256'],
        {n['name']: n['uuid'] for n in ns['networks']}, artifact,
        {op['id']: op['values'] for op in json.loads(artifact)['plan']['operations'] if op['id'] in monitoring.MANUAL},
        intent['software']['ncc'], 'c'*64, now, True, True)
