"""B12 synthetic VLAN/host observations; no infrastructure or network mutations."""
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import hashlib
import json

import pytest

import deployment_approvals as approvals
import deployment_controller as controllers
import deployment_network as network
import deployment_core as core
import deployment_credentials as credentials
import deployment_formation as formation
import deployment_intent as plans
import deployment_reconciliation as recovery
from storage_backend import StorageError
from tests.test_deployment_intent import intent
from tests.test_deployment_dispatch import setup_dispatch, ALICE, BOB
from tests.test_deployment_controller import controller
from tests.test_deployment_credentials import lifecycle
from tests.test_deployment_core import baseline, advance as finish_core
from tests.test_deployment_reconciliation import EvidenceProvider
from tests.deployment_network_fixtures import artifact_for, proof_for
from tests.deployment_core_fixtures import artifact_for as core_artifact, proof_for as core_proof
from tests.deployment_credential_fixtures import artifact_for as credential_artifact, proof_for as credential_proof


class Observer:
    def __init__(self, bundle):
        self.bundle, self.complete = bundle, False
        self.transform = lambda p: p

    def observe(self, intent, graph, run, credential_summary, core_summary):
        if not self.complete:
            raise network.NetworkError('Actual VLAN state is incomplete')
        proof = proof_for(intent, graph, run, approvals._iso(self.bundle[8]['now']))
        assert proof.core_input_sha256 == core_summary['inputSha256']
        assert proof.active_references_sha256 == core.refs_digest(credential_summary, intent, graph, run, proof.cluster_uuid)
        return self.transform(proof)


@pytest.fixture
def network_run(baseline):
    controller, bundle, core_observer, _, _, lifecycle_bundle = baseline
    assert finish_core(baseline)['steps']['core_baseline']['status'] == 'verified'
    probe = lifecycle_bundle[4]
    observer = Observer(bundle)

    def dependencies(run):
        record = controller.get(run, ALICE)
        return record['steps']['credentials']['evidence']['credentials'], record['steps']['core_baseline']['evidence']['core']

    controller.verifier = network.NetworkVerifier(observer, probe, dependencies, controller.verifier)
    calls, preflights = [], []
    callback = {'after': lambda: None}

    def preflight(config, cluster_uuid):
        assert bundle[6].active and cluster_uuid == controller.get(bundle[3], ALICE)['formedClusterUuid']
        preflights.append(config)

    def execute(command):
        assert bundle[6].active
        command.fence.before_mutation()
        calls.append(command)
        observer.complete = True
        callback['after']()
        return {'status': 'success'}

    bundle[6].verify_network_attachment = preflight
    bundle[1].post_deployment = execute
    return controller, bundle, observer, calls, preflights, callback, baseline


def advance(fixture):
    return fixture[0].advance(fixture[1][3], ALICE)


def recover(fixture):
    controller, _, observer, _, _, _, baseline_bundle = fixture
    core_observer = baseline_bundle[2]
    lifecycle_bundle = baseline_bundle[5]
    credential_observer, probe = lifecycle_bundle[3], lifecycle_bundle[4]
    inner = EvidenceProvider(controller)
    controller.reconciler = formation.FormationReconciler(probe, network.NetworkReconciler(observer,
        core.CoreReconciler(core_observer, credentials.CredentialReconciler(credential_observer, inner))))
    return inner


def test_network_smoke_dispatches_existing_workflow_and_binds_independent_vlan_ids(network_run):
    controller, bundle, _, calls, preflights, *_ = network_run
    result = advance(network_run)
    assert result['steps']['network_baseline']['status'] == 'verified'
    assert calls[0].workflow == 'pe-network-baseline' and calls[0].configuration == artifact_for(bundle[4])
    assert len(calls) == len(preflights) == 1
    assert result['formedNetworkIds'] == {'fixture-vlan': '22222222-2222-2222-2222-222222222222'}
    proof = result['steps']['network_baseline']['evidence']
    assert proof['network']['clusterUuid'] == proof['formation']['cluster_uuid'] == result['formedClusterUuid']
    assert 'private-' not in json.dumps(controller.get(bundle[3], ALICE))


@pytest.mark.parametrize('field,value', [('name', 'other'), ('uuid', 'invalid'), ('uuid', '00000000-0000-0000-0000-000000000000'),
    ('vlan_id', 124), ('vlan_id', True), ('subnet_type', 'OVERLAY'), ('bridge', 'br1'), ('ipam_enabled', True)])
def test_job_success_cannot_substitute_for_exact_network_readback(network_run, field, value):
    network_run[2].transform = lambda p: replace(p, networks=(replace(p.networks[0], **{field: value}),))
    result = advance(network_run)
    assert result['status'] == 'uncertain' and result['targetFenceQuarantined']
    assert network_run[0].get(network_run[1][3], ALICE)['steps']['network_baseline']['evidence'] is None


@pytest.mark.parametrize('field,value', [('host_ip', '192.0.2.99'), ('mtu', 9000), ('mtu', True), ('bridge', 'br1'),
    ('bond_mode', 'balance-tcp'), ('interfaces', ('eth0',)), ('links_up', False), ('management_reachable', False)])
def test_all_three_existing_host_attachments_and_management_continuity_are_required(network_run, field, value):
    network_run[2].transform = lambda p: replace(p, hosts=(replace(p.hosts[0], **{field: value}),)+p.hosts[1:])
    assert advance(network_run)['status'] == 'uncertain'


@pytest.mark.parametrize('mode', ['networks_missing', 'hosts_missing', 'duplicate_host', 'wrong_run', 'wrong_cluster', 'core_binding', 'revision_binding', 'stale', 'future'])
def test_complete_fresh_bound_network_evidence_is_required(network_run, mode):
    def transform(p):
        if mode == 'networks_missing':
            return replace(p, networks=())
        if mode == 'hosts_missing':
            return replace(p, hosts=p.hosts[:-1])
        if mode == 'duplicate_host':
            return replace(p, hosts=(p.hosts[0], p.hosts[0], p.hosts[2]))
        if mode == 'wrong_run':
            return replace(p, run_id='other')
        if mode == 'wrong_cluster':
            return replace(p, cluster_uuid='33333333-3333-3333-3333-333333333333')
        if mode == 'core_binding':
            return replace(p, core_input_sha256='a'*64)
        if mode == 'revision_binding':
            return replace(p, active_references_sha256='a'*64)
        return replace(p, observed_at=approvals._iso(network_run[1][8]['now']+timedelta(minutes=1 if mode == 'future' else -6)))
    network_run[2].transform = transform
    result = advance(network_run)
    assert result['status'] == 'uncertain' and 'formedNetworkIds' not in result


@pytest.mark.parametrize('mode', ['preflight', 'digest', 'revision', 'revoked', 'expired'])
def test_failed_admission_cannot_consume_dispatch_or_launch_network_handler(network_run, mode):
    controller, bundle, _, calls, *_ = network_run
    if mode == 'preflight':
        bundle[6].verify_network_attachment = lambda *args: False
    elif mode == 'digest':
        bundle[6].configs['network'] += b' '
    elif mode == 'revision':
        bundle[6].revisions[bundle[6].bound[-1]['pe']['name']] = 'changed'
    elif mode == 'revoked':
        bundle[0].revoke(bundle[2], BOB)
    else:
        bundle[8]['now'] += timedelta(days=2)
    if mode in {'revoked', 'expired'}:
        with pytest.raises(approvals.ApprovalError):
            advance(network_run)
    else:
        assert advance(network_run)['status'] == 'blocked'
        assert 'dispatch' not in bundle[0].get(bundle[2], ALICE)['stepClaims']['network_baseline']
    assert not calls


@pytest.mark.parametrize('mode', ['revision', 'approval', 'fence'])
def test_changes_during_handler_cannot_complete_or_continue(network_run, mode):
    controller, bundle, _, calls, _, callback, _ = network_run
    def change():
        if mode == 'revision':
            bundle[6].revisions[bundle[6].bound[-1]['pe']['name']] = 'changed'
        elif mode == 'approval':
            bundle[0].revoke(bundle[2], BOB)
        else:
            controller.mark_interrupted(bundle[3], controller.get(bundle[3], ALICE)['steps']['network_baseline']['attempt']['id'], ALICE)
    callback['after'] = change
    if mode == 'fence':
        with pytest.raises((controllers.ControllerError, ValueError)):
            advance(network_run)
    else:
        assert advance(network_run)['status'] == 'uncertain'
    assert len(calls) == 1 and controller.get(bundle[3], ALICE)['steps']['network_baseline']['evidence'] is None


def test_recovery_smoke_refreshes_all_dependencies_without_recreating_vlan(network_run):
    controller, bundle, observer, calls, *_ = network_run
    observer.transform = lambda p: replace(p, hosts=())
    advance(network_run)
    observer.transform = lambda p: p
    recover(network_run)
    result = controller.reconcile(bundle[3], ALICE)
    assert result['steps']['network_baseline']['status'] == 'verified' and not result['targetFenceQuarantined']
    assert result['steps']['core_baseline']['evidence']['core']['clusterUuid'] == result['formedClusterUuid']
    assert len(calls) == 1


@pytest.mark.parametrize('mode', ['partial', 'quiescence', 'core_drift', 'stale'])
def test_recovery_requires_complete_network_core_and_quiescence_evidence(network_run, mode):
    controller, bundle, observer, calls, _, _, baseline_bundle = network_run
    observer.transform = lambda p: replace(p, hosts=())
    advance(network_run)
    observer.transform = lambda p: p
    inner = recover(network_run)
    if mode == 'partial':
        observer.complete = False
    elif mode == 'quiescence':
        inner.transform = lambda p: replace(p, remote_operations_stopped=False)
    elif mode == 'core_drift':
        baseline_bundle[2].transform = lambda p: replace(p, state=replace(p.state, health_verified=False))
    else:
        observer.transform = lambda p: replace(p, observed_at=approvals._iso(bundle[8]['now']-timedelta(minutes=6)))
    with pytest.raises(recovery.RecoveryError):
        controller.reconcile(bundle[3], ALICE)
    assert controller.get(bundle[3], ALICE)['targetFenceQuarantined'] and len(calls) == 1


def test_recovery_rejects_replaced_network_uuid_even_with_same_name_vlan_and_bridge(network_run):
    controller, bundle, observer, calls, *_ = network_run
    advance(network_run)
    controller.stop(bundle[3], ALICE)
    observer.transform = lambda p: replace(p, networks=(replace(p.networks[0], uuid='33333333-3333-3333-3333-333333333333'),))
    recover(network_run)
    with pytest.raises(recovery.RecoveryError):
        controller.reconcile(bundle[3], ALICE)
    assert controller.get(bundle[3], ALICE)['formedNetworkIds']['fixture-vlan'].startswith('22222222')
    assert len(calls) == 1


def approved(intent, config):
    data = plans.canonical_json(config).encode()
    values = {'credential_lifecycle': credential_artifact(intent), 'core': core_artifact(intent), 'network': data}
    for binding in intent['configuration_bindings']:
        if binding['id'] in values:
            binding['sha256'] = hashlib.sha256(values[binding['id']]).hexdigest()
    graph = plans.build_graph(intent)
    credential_summary = credentials.validate_evidence(credential_proof(intent, graph, 'run', '2026-10-15T00:00:00Z'),
        intent, graph, 'run', '11111111-1111-1111-1111-111111111111')
    core_summary = core.validate_evidence(core_proof(intent, graph, 'run', '2026-10-15T00:00:00Z'),
        intent, graph, 'run', credential_summary['clusterUuid'], credential_summary)
    return data, graph, credential_summary, core_summary


@pytest.mark.parametrize('mode', ['vlan_zero', 'vlan_big', 'vlan_bool', 'vlan_string', 'duplicate_name', 'duplicate_vlan', 'ipam',
    'overlay', 'lacp', 'uplink_apply', 'manual', 'target', 'old_ref', 'bridge', 'mtu_bool', 'mtu_low', 'missing_host',
    'duplicate_host', 'single_nic', 'interface_injection', 'extra'])
def test_network_artifact_is_closed_explicit_and_cannot_apply_host_reconfiguration(intent, mode):
    config = json.loads(artifact_for(intent))
    operation = config['plan']['operations'][0]
    item = operation['values']['networks'][0]
    attachment = config['attachment']
    if mode.startswith('vlan_'):
        item['vlan_id'] = {'vlan_zero': 0, 'vlan_big': 4095, 'vlan_bool': True, 'vlan_string': '123'}[mode]
    elif mode in {'duplicate_name', 'duplicate_vlan'}:
        duplicate = dict(item)
        duplicate['vlan_id' if mode == 'duplicate_name' else 'name'] = 124 if mode == 'duplicate_name' else 'other'
        operation['values']['networks'].append(duplicate)
    elif mode == 'ipam':
        item['network_ip'] = '192.0.2.0'
    elif mode == 'overlay':
        item['subnet_type'] = 'OVERLAY'
    elif mode in {'lacp', 'uplink_apply'}:
        operation['id'] = 'lacp_sequence' if mode == 'lacp' else 'uplink_intent'
        operation['reviewed'] = True
    elif mode == 'manual':
        operation['mode'] = 'manual'
    elif mode == 'target':
        config['target']['prism_element_ip'] = '192.0.2.99'
    elif mode == 'old_ref':
        config['target']['pe_credential'] = intent['credentials']['pe']['name']
    elif mode == 'bridge':
        attachment['bridge'] = 'br1'
    elif mode in {'mtu_bool', 'mtu_low'}:
        attachment['mtu'] = True if mode == 'mtu_bool' else 1000
    elif mode == 'missing_host':
        attachment['uplinks'].pop()
    elif mode == 'duplicate_host':
        attachment['uplinks'][1] = deepcopy(attachment['uplinks'][0])
    elif mode == 'single_nic':
        attachment['uplinks'][0]['interfaces'] = ['eth0']
    elif mode == 'interface_injection':
        attachment['uplinks'][0]['interfaces'] = ['eth0', 'eth1;command']
    else:
        config['password'] = 'secret'
    data, graph, credential_summary, _ = approved(intent, config)
    with pytest.raises(network.NetworkError):
        network.parse_artifact(data, intent, graph, credential_summary, 'run', credential_summary['clusterUuid'])


def test_network_journal_corruption_cannot_authorize_later_steps(network_run):
    controller, bundle, *_ = network_run
    advance(network_run)
    def corrupt(document):
        document['runs'][bundle[3]]['formedNetworkIds']['fixture-vlan'] = '33333333-3333-3333-3333-333333333333'
    controller.storage.atomic_update_json(controller.path, {}, corrupt)
    with pytest.raises(StorageError):
        controller.get(bundle[3], ALICE)


def test_existing_legacy_script_mapping_smoke_contains_only_create_subnet(network_run):
    import server
    steps, errors = server._build_post_foundation_script_steps('pe-network-baseline', json.loads(artifact_for(network_run[1][4])))
    assert not errors and len(steps) == 1 and steps[0]['script'] == 'CreateSubnetPe'
    assert steps[0]['config']['clusters'][network_run[1][4]['targets']['cluster']['virtual_ip']]['networks'] == [
        {'name': 'fixture-vlan', 'subnet_type': 'VLAN', 'vlan_id': 123}]


@pytest.mark.parametrize('mode', ['valid_order_independent', 'duplicate_uuid', 'missing_network', 'extra_network'])
def test_multiple_vlan_readback_requires_unique_exact_membership(intent, mode):
    config = json.loads(artifact_for(intent))
    config['plan']['operations'][0]['values']['networks'].append({'name': 'fixture-two', 'subnet_type': 'VLAN', 'vlan_id': 124})
    data, graph, credential_summary, core_summary = approved(intent, config)
    proof = proof_for(intent, graph, 'run', '2026-10-15T00:00:00Z')
    second = replace(proof.networks[0], uuid='33333333-3333-3333-3333-333333333333', name='fixture-two', vlan_id=124)
    proof = replace(proof, artifact=data, networks=(second, proof.networks[0]),
        hosts=tuple(replace(h, interfaces=tuple(reversed(h.interfaces))) for h in reversed(proof.hosts)))
    if mode == 'duplicate_uuid':
        proof = replace(proof, networks=(replace(second, uuid=proof.networks[1].uuid), proof.networks[1]))
    elif mode == 'missing_network':
        proof = replace(proof, networks=proof.networks[:1])
    elif mode == 'extra_network':
        proof = replace(proof, networks=proof.networks+(replace(second, name='unmanaged'),))
    if mode == 'valid_order_independent':
        assert network.validate_evidence(proof, intent, graph, 'run', proof.cluster_uuid, credential_summary, core_summary)
    else:
        with pytest.raises(network.NetworkError):
            network.validate_evidence(proof, intent, graph, 'run', proof.cluster_uuid, credential_summary, core_summary)
