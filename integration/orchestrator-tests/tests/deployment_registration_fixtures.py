"""Synthetic B17 two-sided inventory, no live PC or API compatibility claims."""
from copy import deepcopy
import json
import uuid
import deployment_registration as registration
import deployment_intent as plans
from tests.deployment_core_fixtures import artifact_for as core_artifact
from tests.deployment_certificate_fixtures import artifact_for as certificate_artifact
from tests.deployment_hardware_fixtures import proof_for as hardware_proof


def artifact_for(intent):
    config = json.loads(core_artifact(intent))
    policy = json.loads(certificate_artifact(intent))['plan']['operations'][0]['values']
    addresses = {intent['targets']['cluster']['virtual_ip'], intent['targets']['prism_central']['ip']}
    config['plan'] = {'workflow': 'post-foundation-baseline', 'operations': [{'id': 'register_prism_central',
        'mode': 'apply', 'reviewed': True, 'values': {'adapter_contract': registration.ADAPTER_CONTRACT,
        'trust_bundle': deepcopy(policy['trust_bundle']), 'minimum_tls': policy['minimum_tls'],
        'endpoints': [e for e in policy['endpoints'] if e['address'] in addresses]}}]}
    return plans.canonical_json(config).encode()


def state_for(intent, cluster_uuid, registered=True):
    pc, c = intent['targets']['prism_central'], intent['targets']['cluster']
    match = registration.ManagedCluster(cluster_uuid, c['name'], c['virtual_ip'],
        tuple(n['serial'] for n in c['nodes']), tuple(n['host_ip'] for n in c['nodes']), tuple(n['cvm_ip'] for n in c['nodes']),
        'CONNECTED', True)
    policy = registration.policy_for(json.loads(artifact_for(intent)))
    return registration.RegistrationState(pc['uuid'], pc['ip'], intent['software']['pc'], cluster_uuid, (pc['uuid'],) if registered else (),
        (match,) if registered else (), False, True, True, True,
        tuple((e['address'], e['leaf_sha256']) for e in policy['endpoints']),
        tuple((e['address'], 'TLSv1.3') for e in policy['endpoints']), True)


def proof_for(intent, graph, run, now, cluster_uuid='11111111-1111-1111-1111-111111111111', registered=True, challenge_id=None):
    hs = hardware_proof(intent, graph, run, now, cluster_uuid)
    data = artifact_for(intent)
    policy = registration.policy_for(json.loads(data))
    return registration.RegistrationEvidence(run, graph['plan_id'], next(s['input_sha256'] for s in graph['steps'] if s['id'] == 'pc_registration'),
        cluster_uuid, now, hs.active_references_sha256, hs.input_sha256, policy['trust_bundle']['sha256'],
        challenge_id or str(uuid.uuid4()), data, state_for(intent, cluster_uuid, registered))
