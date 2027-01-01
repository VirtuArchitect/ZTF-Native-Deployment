"""B11 synthetic baseline read-back and durable workflow tests; no lab access."""
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import hashlib
import json

import pytest

import deployment_approvals as approvals
import deployment_controller as controllers
import deployment_core as core
import deployment_credentials as credentials
import deployment_formation as formation
import deployment_intent as plans
import deployment_reconciliation as recovery
from storage_backend import StorageError
from tests.test_deployment_intent import intent
from tests.test_deployment_dispatch import setup_dispatch, ALICE, BOB
from tests.test_deployment_controller import controller
from tests.test_deployment_credentials import lifecycle, advance as finish_credentials, reconciler as credential_reconciler
from tests.test_deployment_reconciliation import EvidenceProvider
from tests.deployment_core_fixtures import artifact_for, proof_for
from tests.deployment_credential_fixtures import proof_for as credential_proof


class Observer:
    def __init__(self, bundle):
        self.bundle = bundle
        self.complete = False
        self.transform = lambda p: p

    def observe(self, intent, graph, run, credential_summary):
        if not self.complete:
            raise core.CoreError('Actual core state is incomplete')
        proof = proof_for(intent, graph, run, approvals._iso(self.bundle[8]['now']))
        assert proof.active_references_sha256 == core.refs_digest(credential_summary, intent, graph, run, proof.cluster_uuid)
        return self.transform(proof)


@pytest.fixture
def baseline(lifecycle):
    controller, bundle, adapter, credential_observer, probe, material = lifecycle
    assert finish_credentials(lifecycle)['steps']['credentials']['status'] == 'verified'
    observer = Observer(bundle)
    controller.verifier = core.CoreVerifier(observer, probe,
        lambda run: controller.get(run, ALICE)['steps']['credentials']['evidence']['credentials'], controller.verifier)
    calls = []
    callback = {'after': lambda: None}

    def execute(command):
        assert bundle[6].active
        command.fence.before_mutation()
        calls.append(command)
        observer.complete = True
        callback['after']()
        return {'status': 'success'}

    bundle[1].post_deployment = execute
    return controller, bundle, observer, calls, callback, lifecycle


def advance(baseline):
    return baseline[0].advance(baseline[1][3], ALICE)


def recover(baseline):
    controller, bundle, observer, _, _, lifecycle = baseline
    _, _, _, credential_observer, probe, _ = lifecycle
    inner = EvidenceProvider(controller)
    controller.reconciler = formation.FormationReconciler(probe,
        core.CoreReconciler(observer, credentials.CredentialReconciler(credential_observer, inner)))
    return inner


def test_baseline_smoke_dispatches_exact_bytes_and_records_independent_state_with_new_credentials(baseline):
    controller, bundle, observer, calls, *_ = baseline
    result = advance(baseline)
    assert result['steps']['core_baseline']['status'] == 'verified'
    evidence = result['steps']['core_baseline']['evidence']
    assert evidence['core']['contract'] == core.CONTRACT
    assert evidence['formation']['cluster_uuid'] == result['formedClusterUuid']
    assert evidence['core']['state']['dns_servers'] == ('192.0.2.53',)
    assert calls[0].configuration == artifact_for(bundle[4]) and len(calls) == 1
    assert bundle[6].bound[-1]['pe']['name'] != bundle[4]['credentials']['pe']['name']
    assert 'private-' not in json.dumps(controller.get(bundle[3], ALICE))


@pytest.mark.parametrize('field,value', [
    ('dns_servers', ('192.0.2.99',)), ('dns_servers', ('192.0.2.53', '192.0.2.99')),
    ('ntp_servers', ()), ('ha_enabled', False), ('host_failures', True), ('pulse_enabled', True),
    ('eula_accepted', False), ('health_verified', False), ('health_verified', 'pass')])
def test_job_success_cannot_substitute_for_exact_baseline_readback(baseline, field, value):
    controller, bundle, observer, calls, *_ = baseline
    observer.transform = lambda p: replace(p, state=replace(p.state, **{field: value}))
    result = advance(baseline)
    assert result['status'] == 'uncertain' and result['targetFenceQuarantined'] and len(calls) == 1
    assert controller.get(bundle[3], ALICE)['steps']['core_baseline']['evidence'] is None
    with pytest.raises(controllers.ControllerError):
        controller.retry_blocked(bundle[3], ALICE)


@pytest.mark.parametrize('field,value', [('run_id', 'other'), ('plan_id', 'other'),
    ('cluster_uuid', '22222222-2222-2222-2222-222222222222'), ('active_references_sha256', '0'*64)])
def test_observation_scope_and_credential_revision_binding_cannot_change(baseline, field, value):
    baseline[2].transform = lambda p: replace(p, **{field: value})
    assert advance(baseline)['status'] == 'uncertain'


@pytest.mark.parametrize('delta', [timedelta(minutes=-6), timedelta(seconds=-1), timedelta(minutes=1)])
def test_stale_future_or_pre_attempt_readback_is_rejected(baseline, delta):
    baseline[2].transform = lambda p: replace(p, observed_at=approvals._iso(baseline[1][8]['now']+delta))
    assert advance(baseline)['status'] == 'uncertain'


@pytest.mark.parametrize('mode', ['digest', 'revision', 'revoked', 'expired'])
def test_admission_and_revision_gates_prevent_baseline_dispatch(baseline, mode):
    controller, bundle, _, calls, *_ = baseline
    if mode == 'digest':
        bundle[6].configs['core'] += b' '
    elif mode == 'revision':
        summary = controller.get(bundle[3], ALICE)['steps']['credentials']['evidence']['credentials']
        bundle[6].revisions[summary['artifact']['accounts']['pe']['desired']['name']] = 'changed'
    elif mode == 'revoked':
        bundle[0].revoke(bundle[2], BOB)
    else:
        bundle[8]['now'] += timedelta(days=2)
    if mode in {'expired', 'revoked'}:
        with pytest.raises(approvals.ApprovalError):
            advance(baseline)
    else:
        assert advance(baseline)['status'] == 'blocked'
    assert not calls


@pytest.mark.parametrize('mode', ['revoke', 'fence'])
def test_approval_and_fence_loss_during_handler_prevent_completion(baseline, mode):
    controller, bundle, _, calls, callback, _ = baseline
    def change():
        if mode == 'revoke':
            bundle[0].revoke(bundle[2], BOB)
        else:
            controller.mark_interrupted(bundle[3], controller.get(bundle[3], ALICE)['steps']['core_baseline']['attempt']['id'], ALICE)
    callback['after'] = change
    if mode == 'fence':
        with pytest.raises((controllers.ControllerError, ValueError)):
            advance(baseline)
    else:
        assert advance(baseline)['status'] == 'uncertain'
    assert len(calls) == 1 and controller.get(bundle[3], ALICE)['steps']['core_baseline']['evidence'] is None


def test_recovery_smoke_refreshes_b09_b10_b11_and_never_replays_scripts(baseline):
    controller, bundle, observer, calls, *_ = baseline
    observer.transform = lambda p: replace(p, state=replace(p.state, health_verified=False))
    assert advance(baseline)['status'] == 'uncertain'
    observer.transform = lambda p: p
    recover(baseline)
    result = controller.reconcile(bundle[3], ALICE)
    assert result['steps']['core_baseline']['status'] == 'verified' and not result['targetFenceQuarantined']
    assert result['steps']['credentials']['evidence']['credentials']['clusterUuid'] == result['formedClusterUuid']
    assert len(calls) == 1


@pytest.mark.parametrize('mode', ['incomplete', 'quiescence', 'stale'])
def test_recovery_requires_complete_fresh_state_and_b08_quiescence(baseline, mode):
    controller, bundle, observer, calls, *_ = baseline
    observer.transform = lambda p: replace(p, state=replace(p.state, health_verified=False))
    advance(baseline)
    observer.transform = lambda p: p
    inner = recover(baseline)
    if mode == 'incomplete':
        observer.complete = False
    elif mode == 'quiescence':
        inner.transform = lambda p: replace(p, remote_operations_stopped=False)
    else:
        observer.transform = lambda p: replace(p, observed_at=approvals._iso(bundle[8]['now']-timedelta(minutes=6)))
    with pytest.raises(recovery.RecoveryError):
        controller.reconcile(bundle[3], ALICE)
    assert controller.get(bundle[3], ALICE)['targetFenceQuarantined'] and len(calls) == 1


@pytest.mark.parametrize('mode', ['manual', 'registration', 'dsip', 'duplicate', 'target', 'old_credential',
    'missing', 'ha_bool', 'dns', 'extra', 'pulse_default', 'eula_unreviewed'])
def test_core_artifact_is_explicit_closed_and_scoped(intent, mode):
    config = json.loads(artifact_for(intent))
    ops = config['plan']['operations']
    if mode == 'manual':
        ops[0]['mode'] = 'manual'
    elif mode in {'registration', 'dsip'}:
        ops.append({'id': 'register_prism_central' if mode == 'registration' else 'data_services_ip',
                    'mode': 'apply', 'reviewed': True, 'values': {}})
    elif mode == 'duplicate':
        ops.append(deepcopy(ops[0]))
    elif mode == 'target':
        config['target']['prism_element_ip'] = '192.0.2.99'
    elif mode == 'old_credential':
        config['target']['pe_credential'] = intent['credentials']['pe']['name']
    elif mode == 'missing':
        ops.pop()
    elif mode == 'ha_bool':
        ops[3]['values']['host_failures'] = True
    elif mode == 'dns':
        ops[1]['values']['servers'] = ['https://other.invalid/']
    elif mode == 'extra':
        config['password'] = 'secret'
    elif mode == 'pulse_default':
        ops[-1]['values'] = {}
    else:
        ops.insert(0, {'id': 'accept_eula', 'mode': 'apply', 'reviewed': False, 'values': {
            'username': 'fixture', 'company_name': 'fixture', 'job_title': 'fixture', 'enable_pulse': False}})
    data = plans.canonical_json(config).encode()
    next(b for b in intent['configuration_bindings'] if b['id'] == 'core')['sha256'] = hashlib.sha256(data).hexdigest()
    from tests.deployment_credential_fixtures import artifact_for as credential_artifact
    next(b for b in intent['configuration_bindings'] if b['id'] == 'credential_lifecycle')['sha256'] = hashlib.sha256(credential_artifact(intent)).hexdigest()
    graph = plans.build_graph(intent)
    summary = credentials.validate_evidence(credential_proof(intent, graph, 'run', '2026-10-15T00:00:00Z'),
        intent, graph, 'run', '11111111-1111-1111-1111-111111111111')
    with pytest.raises(core.CoreError):
        core.parse_artifact(data, intent, graph, summary, 'run', summary['clusterUuid'])


def test_stored_core_corruption_is_rejected_on_reload(baseline):
    controller, bundle, *_ = baseline
    advance(baseline)
    def corrupt(document):
        document['runs'][bundle[3]]['steps']['core_baseline']['evidence']['core']['state']['pulse_enabled'] = True
    controller.storage.atomic_update_json(controller.path, {}, corrupt)
    with pytest.raises(StorageError):
        controller.get(bundle[3], ALICE)


def test_existing_legacy_validator_and_script_mapping_accept_strict_core_contract(baseline):
    import server
    config = json.loads(artifact_for(baseline[1][4]))
    steps, errors = server._build_post_foundation_script_steps('post-foundation-baseline', config)
    assert not errors
    assert [s['script'] for s in steps] == ['', 'AddNameServersPe', 'AddNtpServersPe', 'HaReservation', 'UpdatePulsePe']


def test_revision_change_during_core_handler_retains_quarantine(baseline):
    controller, bundle, _, calls, callback, _ = baseline
    def change():
        ref = bundle[6].bound[-1]['cluster']
        bundle[6].revisions[ref['name']] = 'changed'
    callback['after'] = change
    result = advance(baseline)
    assert result['status'] == 'uncertain' and result['targetFenceQuarantined'] and len(calls) == 1


def approved(intent, config):
    from tests.deployment_credential_fixtures import artifact_for as credential_artifact
    data = plans.canonical_json(config).encode()
    for binding in intent['configuration_bindings']:
        if binding['id'] == 'core':
            binding['sha256'] = hashlib.sha256(data).hexdigest()
        elif binding['id'] == 'credential_lifecycle':
            binding['sha256'] = hashlib.sha256(credential_artifact(intent)).hexdigest()
    graph = plans.build_graph(intent)
    summary = credentials.validate_evidence(credential_proof(intent, graph, 'run', '2026-10-15T00:00:00Z'),
        intent, graph, 'run', '11111111-1111-1111-1111-111111111111')
    return data, graph, summary


@pytest.mark.parametrize('mismatch', [None, 'replication_factor', 'advertised_capacity_gb', 'reserved_gb',
    'compression_enabled', 'erasure_code', 'on_disk_dedup', 'missing', 'duplicate'])
def test_explicit_storage_policy_requires_exact_managed_container_readback(intent, mismatch):
    container = {'name': 'fixture', 'replication_factor': 2, 'advertised_capacity_gb': 1024,
                 'reserved_gb': 0, 'compression_enabled': True, 'erasure_code': 'OFF', 'on_disk_dedup': 'OFF'}
    config = json.loads(artifact_for(intent))
    config['plan']['operations'].append({'id': 'storage_containers', 'mode': 'apply', 'reviewed': False,
                                        'values': {'containers': [container]}})
    data, graph, summary = approved(intent, config)
    proof = replace(proof_for(intent, graph, 'run', '2026-10-15T00:00:00Z'), artifact=data)
    actual = deepcopy(container)
    if mismatch in {'replication_factor', 'advertised_capacity_gb', 'reserved_gb'}:
        actual[mismatch] += 1
    elif mismatch == 'compression_enabled':
        actual[mismatch] = False
    elif mismatch in {'erasure_code', 'on_disk_dedup'}:
        actual[mismatch] = 'ON'
    containers = () if mismatch == 'missing' else (actual, actual) if mismatch == 'duplicate' else (actual,)
    proof = replace(proof, state=replace(proof.state, containers=containers))
    if mismatch is None:
        assert core.validate_evidence(proof, intent, graph, 'run', proof.cluster_uuid, summary)
    else:
        with pytest.raises(core.CoreError):
            core.validate_evidence(proof, intent, graph, 'run', proof.cluster_uuid, summary)


@pytest.mark.parametrize('mode', ['explicit', 'conflicting_pulse', 'wrong_order'])
def test_eula_requires_explicit_review_and_consistent_telemetry_intent(intent, mode):
    config = json.loads(artifact_for(intent))
    eula = {'id': 'accept_eula', 'mode': 'apply', 'reviewed': True, 'values': {
        'username': 'fixture', 'company_name': 'fixture', 'job_title': 'fixture', 'enable_pulse': mode == 'conflicting_pulse'}}
    config['plan']['operations'].insert(0 if mode != 'wrong_order' else len(config['plan']['operations']), eula)
    data, graph, summary = approved(intent, config)
    if mode == 'explicit':
        assert core.parse_artifact(data, intent, graph, summary, 'run', summary['clusterUuid'])
    else:
        with pytest.raises(core.CoreError):
            core.parse_artifact(data, intent, graph, summary, 'run', summary['clusterUuid'])
