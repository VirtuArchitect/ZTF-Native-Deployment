"""Synthetic B18 readiness/compatibility examples, never vendor support evidence."""
from copy import deepcopy
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from deployment_approvals import _iso

FIXTURE_START = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)-timedelta(days=1)
import deployment_lifecycle as lifecycle
import deployment_intent as plans
from tests.deployment_registration_fixtures import artifact_for as registration_artifact, proof_for as registration_proof


def compatibility_for(intent):
    return plans.canonical_json({'contract': lifecycle.COMPATIBILITY_CONTRACT, 'profile_id': intent['profile_id'],
        'hardware': deepcopy(intent['hardware']), 'software': deepcopy(intent['software']), 'builds': deepcopy(intent['builds']),
        'source': {'name': 'synthetic-profile-review', 'version': 'revision-1', 'sha256': 'd'*64},
        'support': 'supported', 'valid_from': _iso(FIXTURE_START), 'valid_until': _iso(FIXTURE_START+timedelta(days=31))}).encode()


def artifact_for(intent):
    config = json.loads(registration_artifact(intent))
    policy = config['plan']['operations'][0]['values']
    policy['adapter_contract'] = lifecycle.ADAPTER_CONTRACT
    policy['compatibility'] = {'name': 'lifecycle-matrix-fixture', 'version': 'revision-1',
                               'sha256': hashlib.sha256(compatibility_for(intent)).hexdigest()}
    config['plan'] = {'workflow': 'lifecycle-readiness', 'operations': [{'id': 'lifecycle_readiness_evidence',
        'mode': 'evidence', 'reviewed': False, 'values': policy}]}
    return plans.canonical_json(config).encode()


def state_for(intent, cluster_uuid, now):
    versions, pc = intent['software'], intent['targets']['prism_central']
    nodes = tuple(lifecycle.LifecycleNode(n['serial'], f'00000000-0000-0000-0000-00000000000{index}', n['host_ip'], n['cvm_ip'],
        versions['aos'], versions['ahv'], deepcopy(intent['hardware']['firmware']))
        for index, n in enumerate(intent['targets']['cluster']['nodes'], 1))
    policy = lifecycle.policy_for(json.loads(artifact_for(intent)))
    return lifecycle.LifecycleState(cluster_uuid, pc['uuid'], pc['ip'], pc['uuid'], cluster_uuid, True, True,
        {k: versions[k] for k in ('aos', 'ahv', 'ncc', 'lcm')}, {k: versions[k] for k in ('pc', 'lcm')}, nodes,
        True, False, False, False, True, 'a'*64, now, 'b'*64, now, True, 'c'*64, now, True, 0, 0, True, True,
        tuple((e['address'], e['leaf_sha256']) for e in policy['endpoints']),
        tuple((e['address'], 'TLSv1.3') for e in policy['endpoints']), True)


def proof_for(intent, graph, run, now, cluster_uuid='11111111-1111-1111-1111-111111111111', challenge_id=None):
    rs = registration_proof(intent, graph, run, now, cluster_uuid)
    data = artifact_for(intent)
    policy = lifecycle.policy_for(json.loads(data))
    return lifecycle.LifecycleEvidence(run, graph['plan_id'], next(s['input_sha256'] for s in graph['steps'] if s['id'] == 'lifecycle_readiness'),
        cluster_uuid, now, rs.active_references_sha256, rs.input_sha256, policy['trust_bundle']['sha256'],
        policy['compatibility']['sha256'], challenge_id or str(uuid.uuid4()), data, compatibility_for(intent), state_for(intent, cluster_uuid, now))
