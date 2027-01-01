"""Synthetic B12 profile and observations; no hardware or vendor defaults."""
import json
import deployment_network as network
import deployment_core as core
import deployment_credentials as credentials
import deployment_intent as plans
from tests.deployment_core_fixtures import artifact_for as core_artifact, proof_for as core_proof
from tests.deployment_credential_fixtures import proof_for as credential_proof


def artifact_for(intent):
    config = json.loads(core_artifact(intent))
    config['plan'] = {'workflow': 'pe-network-baseline', 'operations': [
        {'id': 'vm_networks', 'mode': 'apply', 'reviewed': False, 'values': {
            'networks': [{'name': 'fixture-vlan', 'subnet_type': 'VLAN', 'vlan_id': 123}]}}]}
    config['attachment'] = {'bridge': 'br0', 'mtu': 1500, 'bond_mode': 'active-backup',
        'uplinks': [{'host_ip': n['host_ip'], 'interfaces': ['eth0', 'eth1']} for n in intent['targets']['cluster']['nodes']]}
    return plans.canonical_json(config).encode()


def proof_for(intent, graph, run, now, cluster_uuid='11111111-1111-1111-1111-111111111111'):
    summary = credentials.validate_evidence(credential_proof(intent, graph, run, now), intent, graph, run, cluster_uuid)
    config = json.loads(artifact_for(intent))
    return network.NetworkEvidence(run, graph['plan_id'], next(s['input_sha256'] for s in graph['steps'] if s['id'] == 'network_baseline'),
        cluster_uuid, now, core.refs_digest(summary, intent, graph, run, cluster_uuid), core_proof(intent, graph, run, now).input_sha256,
        artifact_for(intent), (network.VMNetwork('22222222-2222-2222-2222-222222222222', 'fixture-vlan', 'VLAN', 123, 'br0', False),),
        tuple(network.HostAttachment(u['host_ip'], 'br0', 1500, 'active-backup', tuple(u['interfaces']), True, True)
              for u in config['attachment']['uplinks']))
