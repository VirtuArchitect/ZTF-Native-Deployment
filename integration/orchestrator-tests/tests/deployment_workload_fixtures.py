"""Synthetic B19 reference VM standards; no live VM or vendor default."""
import json
import uuid
import deployment_workload as workload
import deployment_intent as plans
from tests.deployment_lifecycle_fixtures import artifact_for as lifecycle_artifact, compatibility_for, proof_for as lifecycle_proof


def artifact_for(intent):
    config = json.loads(lifecycle_artifact(intent))
    policy = config['plan']['operations'][0]['values']
    policy['adapter_contract'] = workload.ADAPTER_CONTRACT
    policy['vms'] = [{'uuid': '33333333-3333-3333-3333-333333333333', 'name': 'reference-vm',
        'num_vcpus': 2, 'memory_mib': 4096, 'boot_type': 'UEFI', 'secure_boot': True, 'ngt_enabled': True,
        'power_state': 'ON', 'network_uuids': ['22222222-2222-2222-2222-222222222222'],
        'storage_container_uuid': '44444444-4444-4444-4444-444444444444', 'categories': {'Environment': 'UAT'}}]
    config['plan'] = {'workflow': 'workload-standards', 'operations': [{'id': 'workload_standards_evidence',
        'mode': 'evidence', 'reviewed': False, 'values': policy}]}
    return plans.canonical_json(config).encode()


def state_for(intent, cluster_uuid, now):
    policy = workload.policy_for(json.loads(artifact_for(intent)))
    vms = tuple(workload.WorkloadVM(**{**v, 'cluster_uuid': cluster_uuid,
        'network_uuids': tuple(v['network_uuids']), 'categories': tuple(v['categories'].items()),
        'storage_container_cluster_uuid': cluster_uuid, 'pending_task': False}) for v in policy['vms'])
    return workload.WorkloadState(cluster_uuid, intent['targets']['prism_central']['uuid'], True, True, True, True,
        vms, True, True, tuple((e['address'], e['leaf_sha256']) for e in policy['endpoints']),
        tuple((e['address'], 'TLSv1.3') for e in policy['endpoints']), True)


def proof_for(intent, graph, run, now, cluster_uuid='11111111-1111-1111-1111-111111111111', challenge_id=None):
    ls = lifecycle_proof(intent, graph, run, now, cluster_uuid)
    data = artifact_for(intent)
    policy = workload.policy_for(json.loads(data))
    return workload.WorkloadEvidence(run, graph['plan_id'], next(s['input_sha256'] for s in graph['steps'] if s['id'] == 'workload_standards'),
        cluster_uuid, now, ls.active_references_sha256, ls.input_sha256, policy['trust_bundle']['sha256'],
        policy['compatibility']['sha256'], challenge_id or str(uuid.uuid4()), data, compatibility_for(intent), state_for(intent, cluster_uuid, now))
