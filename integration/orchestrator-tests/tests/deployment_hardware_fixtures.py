"""Synthetic B16 inventory; no live hardware or recommended boot policy."""
from copy import deepcopy
import hashlib
import json
import deployment_hardware as hardware
import deployment_credentials as credentials
import deployment_core as core
import deployment_intent as plans
from tests.deployment_core_fixtures import artifact_for as core_artifact
from tests.deployment_credential_fixtures import artifact_for as credential_artifact
from tests.deployment_certificate_fixtures import proof_for as certificate_proof, PUBLIC_CA


def artifact_for(intent):
    config = json.loads(core_artifact(intent))
    accounts = json.loads(credential_artifact(intent))['accounts']
    nodes = []
    for n in intent['targets']['cluster']['nodes']:
        nodes.append({**{k: n[k] for k in ('serial', 'bmc_ip', 'host_ip', 'cvm_ip')},
            'bmc_credential': accounts['bmc:'+n['serial'].casefold()]['desired'], 'bmc_https_port': 443,
            'bmc_server_name': n['bmc_ip'], 'bmc_certificate_sha256': hashlib.sha256(n['serial'].encode()).hexdigest(),
            'host_ssh_key_sha256': accounts['hypervisor']['ssh_host_keys'][n['host_ip']]})
    config['plan'] = {'workflow': 'hardware-out-of-band-baseline', 'operations': [{'id': 'hardware_inventory_evidence',
        'mode': 'evidence', 'reviewed': False, 'values': {'adapter_contract': hardware.ADAPTER_CONTRACT,
        'trust_bundle': {'name': 'hardware-ca-fixture', 'version': 'revision-1', 'sha256': hashlib.sha256(PUBLIC_CA).hexdigest()},
        'minimum_tls': 'TLSv1.2', 'boot_mode': 'UEFI', 'secure_boot_required': True, 'nodes': nodes}}]}
    return plans.canonical_json(config).encode()


def node_for(n, intent, now):
    index = [v['serial'] for v in intent['targets']['cluster']['nodes']].index(n['serial'])+1
    uid = f'00000000-0000-0000-0000-00000000000{index}'
    return hardware.HardwareNode(n['serial'], n['serial'], uid, uid, n['bmc_ip'], n['bmc_ip'], n['host_ip'], n['cvm_ip'],
        intent['hardware']['vendor'], intent['hardware']['model'], deepcopy(intent['hardware']['firmware']),
        'UEFI', 'UEFI', True, True, 'On', 'OK', False, n['bmc_certificate_sha256'], 'TLSv1.3', True, True, True,
        n['host_ssh_key_sha256'], now)


def proof_for(intent, graph, run, now, cluster_uuid='11111111-1111-1111-1111-111111111111'):
    ct = certificate_proof(intent, graph, run, now, cluster_uuid)
    data = artifact_for(intent)
    policy = hardware.policy_for(json.loads(data))
    return hardware.HardwareEvidence(run, graph['plan_id'], next(s['input_sha256'] for s in graph['steps'] if s['id'] == 'hardware_oob'),
        cluster_uuid, now, ct.active_references_sha256, ct.input_sha256, policy['trust_bundle']['sha256'], data,
        tuple(node_for(n, intent, now) for n in policy['nodes']))
