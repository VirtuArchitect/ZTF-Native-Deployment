"""Synthetic B14 policy, not vendor defaults or compatibility evidence."""
import json
import deployment_security as security
import deployment_monitoring as monitoring
import deployment_network as network
import deployment_core as core
import deployment_credentials as credentials
from deployment_intent import canonical_json
from tests.deployment_core_fixtures import artifact_for as core_artifact, proof_for as core_proof
from tests.deployment_credential_fixtures import proof_for as credential_proof
from tests.deployment_network_fixtures import proof_for as network_proof
from tests.deployment_monitoring_fixtures import proof_for as monitoring_proof


def artifact_for(intent):
    config = json.loads(core_artifact(intent))
    config['plan'] = {'workflow': 'pe-security-hardening', 'operations': [
        {'id': key, 'mode': 'manual', 'reviewed': False,
         'values': {'enabled': True, 'interval_days': 1} if key == 'scma_schedule' else {'enabled': True}}
        for key in security.MANUAL]}
    return canonical_json(config).encode()


def identity_artifact(intent):
    return canonical_json({'contract': security.IDENTITY_CONTRACT, 'mode': 'verify_only',
        'target': dict(json.loads(core_artifact(intent))['target'], prism_central_uuid=intent['targets']['prism_central']['uuid']),
        'directory': {'uuid': '33333333-3333-3333-3333-333333333333', 'domain': 'example.test',
                      'servers': ['directory.example.test'], 'port': 636, 'tls_required': True},
        'role_mappings': [{'group_uuid': '44444444-4444-4444-4444-444444444444', 'role': 'read_only'},
                          {'group_uuid': '55555555-5555-5555-5555-555555555555', 'role': 'cluster_admin'}],
        'probe_credentials': {role: {'name': 'identity-'+role, 'version': 'revision-1'} for role in security.ROLES}}).encode()


def proof_for(intent, graph, run, now, cluster_uuid='11111111-1111-1111-1111-111111111111'):
    cs = credentials.validate_evidence(credential_proof(intent, graph, run, now), intent, graph, run, cluster_uuid)
    cp = core.validate_evidence(core_proof(intent, graph, run, now), intent, graph, run, cluster_uuid, cs)
    ns = network.validate_evidence(network_proof(intent, graph, run, now), intent, graph, run, cluster_uuid, cs, cp)
    ms = monitoring.validate_evidence(monitoring_proof(intent, graph, run, now), intent, graph, run, cluster_uuid, cs, cp, ns)
    config, identity = json.loads(artifact_for(intent)), json.loads(identity_artifact(intent))
    return security.SecurityEvidence(run, graph['plan_id'], next(s['input_sha256'] for s in graph['steps'] if s['id'] == 'identity_security'),
        cluster_uuid, now, core.refs_digest(cs, intent, graph, run, cluster_uuid), ms['inputSha256'], security.refs_digest(identity),
        artifact_for(intent), identity_artifact(intent), security.expected_security(config, intent),
        {key: identity[key] for key in ('directory', 'role_mappings')},
        (security.AccessCheck('read_only', True, True, False), security.AccessCheck('cluster_admin', True, True, True),
         security.AccessCheck('denied', True, False, False)), True, True)
