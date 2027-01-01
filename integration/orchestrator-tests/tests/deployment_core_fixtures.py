"""Synthetic B11 artifacts and read-back; no vendor compatibility claim."""
import json
import deployment_core as core
import deployment_credentials as credentials
import deployment_intent as plans
from tests.deployment_credential_fixtures import artifact_for as credential_artifact, proof_for as credential_proof


def artifact_for(intent):
    accounts = json.loads(credential_artifact(intent))['accounts']
    return plans.canonical_json({
        'ztf_orchestrator': {'workflow_family': 'post_foundation', 'execution_mode': 'orchestrator_managed_plan'},
        'target': {'prism_element_ip': intent['targets']['cluster']['virtual_ip'],
                   'cluster_name': intent['targets']['cluster']['name'],
                   'prism_central_ip': intent['targets']['prism_central']['ip'],
                   'pe_credential': accounts['pe']['desired']['name'],
                   'cvm_credential': accounts['cluster']['desired']['name'],
                   'pc_credential': accounts['pc']['desired']['name']},
        'plan': {'workflow': 'post-foundation-baseline', 'operations': [
            {'id': key, 'mode': 'evidence' if key == 'health_check' else 'apply', 'reviewed': False, 'values': value}
            for key, value in [('health_check', {}), ('dns_servers', {'servers': ['192.0.2.53']}),
                ('ntp_servers', {'servers': ['time.example.test']}), ('ha_reservation', {'enabled': True, 'host_failures': 1}),
                ('update_pulse', {'enabled': False})]]}}).encode()


def proof_for(intent, graph, run, now, cluster_uuid='11111111-1111-1111-1111-111111111111'):
    summary = credentials.validate_evidence(credential_proof(intent, graph, run, now), intent, graph, run, cluster_uuid)
    return core.CoreEvidence(run, graph['plan_id'], next(s['input_sha256'] for s in graph['steps'] if s['id'] == 'core_baseline'),
        cluster_uuid, now, core.refs_digest(summary, intent, graph, run, cluster_uuid), artifact_for(intent),
        core.CoreState(('192.0.2.53',), ('time.example.test',), True, 1, False, True, True, ()))
