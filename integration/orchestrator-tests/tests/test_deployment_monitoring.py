"""B13 synthetic acceptance and recovery; no messages or vendor mutations."""
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import hashlib
import json

import pytest
import deployment_approvals as approvals
import deployment_controller as controllers
import deployment_monitoring as monitoring
import deployment_formation as formation
import deployment_reconciliation as recovery
import deployment_intent as plans
from storage_backend import StorageError
from tests.test_deployment_intent import intent
from tests.test_deployment_dispatch import setup_dispatch, ALICE, BOB, reserve, invoke
from tests.test_deployment_controller import controller
from tests.test_deployment_credentials import lifecycle
from tests.test_deployment_core import baseline
from tests.test_deployment_network import network_run, advance as finish_network, recover as network_recover
from tests.deployment_monitoring_fixtures import artifact_for, proof_for


class Observer:
    def __init__(self, bundle):
        self.bundle, self.complete = bundle, False
        self.transform = lambda p: p

    def observe(self, intent, graph, run, credential_summary, core_summary, network_summary):
        if not self.complete:
            raise monitoring.MonitoringError('No independently verified monitoring configuration')
        return self.transform(proof_for(intent, graph, run, approvals._iso(self.bundle[8]['now'])))


@pytest.fixture
def monitoring_run(network_run):
    c, bundle = network_run[:2]
    assert finish_network(network_run)['steps']['network_baseline']['status'] == 'verified'
    observer = Observer(bundle)
    probe = network_run[6][5][4]

    def dependencies(run):
        record = c.get(run, ALICE)
        return tuple(record['steps'][sid]['evidence'][key] for sid, key in
                     [('credentials', 'credentials'), ('core_baseline', 'core'), ('network_baseline', 'network')])

    c.verifier = monitoring.MonitoringVerifier(observer, probe, dependencies, c.verifier)
    calls, callback = [], {'after': lambda: None}

    def execute(command):
        assert bundle[6].active
        command.fence.before_mutation()
        calls.append(command)
        observer.complete = True
        callback['after']()
        return {'status': 'success'}

    bundle[1].post_deployment = execute
    return c, bundle, observer, calls, callback, network_run


def advance(f):
    return f[0].advance(f[1][3], ALICE)


def recover(f):
    inner = network_recover(f[5])
    # Formation must wrap all typed refreshers so B10's desired PE is used.
    probe = f[5][6][5][4]
    f[0].reconciler = formation.FormationReconciler(probe,
        monitoring.MonitoringReconciler(f[2], f[0].reconciler.other))
    return inner


def test_monitoring_workflow_smoke_binds_independent_settings_ncc_and_dependencies(monitoring_run):
    c, bundle, _, calls, *_ = monitoring_run
    result = advance(monitoring_run)
    assert result['steps']['monitoring']['status'] == 'verified'
    assert len(calls) == 1 and calls[0].workflow == 'pe-monitoring-baseline'
    assert calls[0].configuration == artifact_for(bundle[4])
    evidence = result['steps']['monitoring']['evidence']
    assert evidence['formation']['cluster_uuid'] == evidence['monitoring']['clusterUuid'] == result['formedClusterUuid']
    assert evidence['monitoring']['networkIds'] == result['formedNetworkIds']
    assert monitoring.from_summary(evidence['monitoring']).ncc_passed is True
    assert c.get(bundle[3], ALICE)['steps']['monitoring']['status'] == 'verified'


@pytest.mark.parametrize('field,value', [
    ('run_id', 'other'), ('plan_id', 'other'), ('input_sha256', 'a'*64),
    ('cluster_uuid', '33333333-3333-3333-3333-333333333333'),
    ('active_references_sha256', 'a'*64), ('core_input_sha256', 'a'*64), ('network_input_sha256', 'a'*64),
    ('network_ids', {}), ('ncc_passed', False), ('ncc_passed', 1), ('ncc_version', 'other'),
    ('ncc_report_sha256', 'not-a-digest'), ('secret_configuration_verified', False), ('settings', {})])
def test_job_success_cannot_replace_complete_bound_monitoring_proof(monitoring_run, field, value):
    monitoring_run[2].transform = lambda p: replace(p, **{field: value})
    result = advance(monitoring_run)
    assert result['status'] == 'uncertain' and result['targetFenceQuarantined']
    assert monitoring_run[0].get(monitoring_run[1][3], ALICE)['steps']['monitoring']['evidence'] is None


@pytest.mark.parametrize('control', monitoring.MANUAL)
def test_every_manual_control_needs_exact_actual_readback(monitoring_run, control):
    def transform(p):
        values = deepcopy(p.settings)
        values.pop(control)
        return replace(p, settings=values)
    monitoring_run[2].transform = transform
    assert advance(monitoring_run)['status'] == 'uncertain'


@pytest.mark.parametrize('field,minutes', [('observed_at', -6), ('observed_at', 1),
    ('ncc_completed_at', -6), ('ncc_completed_at', 1)])
def test_monitoring_and_ncc_must_be_fresh_after_attempt(monitoring_run, field, minutes):
    monitoring_run[2].transform = lambda p: replace(p, **{field:
        approvals._iso(monitoring_run[1][8]['now']+timedelta(minutes=minutes))})
    assert advance(monitoring_run)['status'] == 'uncertain'


@pytest.mark.parametrize('mode', ['digest', 'revision', 'revoked', 'expired'])
def test_admission_failure_never_launches_handler_or_spends_monitoring(monitoring_run, mode):
    c, bundle, _, calls, *_ = monitoring_run
    if mode == 'digest':
        bundle[6].configs['monitoring'] += b' '
    elif mode == 'revision':
        bundle[6].revisions[bundle[6].bound[-1]['pe']['name']] = 'changed'
    elif mode == 'revoked':
        bundle[0].revoke(bundle[2], BOB)
    else:
        bundle[8]['now'] += timedelta(days=2)
    if mode in {'revoked', 'expired'}:
        with pytest.raises(approvals.ApprovalError):
            advance(monitoring_run)
    else:
        assert advance(monitoring_run)['status'] == 'blocked'
        assert 'dispatch' not in bundle[0].get(bundle[2], ALICE)['stepClaims']['monitoring']
    assert not calls


@pytest.mark.parametrize('mode', ['revision', 'approval', 'fence'])
def test_changes_during_handler_cannot_complete_monitoring(monitoring_run, mode):
    c, bundle, _, calls, callback, _ = monitoring_run
    def change():
        if mode == 'revision':
            bundle[6].revisions[bundle[6].bound[-1]['pe']['name']] = 'changed'
        elif mode == 'approval':
            bundle[0].revoke(bundle[2], BOB)
        else:
            c.mark_interrupted(bundle[3], c.get(bundle[3], ALICE)['steps']['monitoring']['attempt']['id'], ALICE)
    callback['after'] = change
    if mode == 'fence':
        with pytest.raises((controllers.ControllerError, ValueError)):
            advance(monitoring_run)
    else:
        assert advance(monitoring_run)['status'] == 'uncertain'
    assert len(calls) == 1 and c.get(bundle[3], ALICE)['steps']['monitoring']['evidence'] is None


def test_monitoring_recovery_smoke_refreshes_all_dependencies_without_replay(monitoring_run):
    c, bundle, observer, calls, *_ = monitoring_run
    observer.transform = lambda p: replace(p, ncc_passed=False)
    advance(monitoring_run)
    observer.transform = lambda p: p
    recover(monitoring_run)
    result = c.reconcile(bundle[3], ALICE)
    assert result['steps']['monitoring']['status'] == 'verified' and not result['targetFenceQuarantined']
    assert len(calls) == 1


@pytest.mark.parametrize('mode', ['partial', 'quiescence', 'network_drift', 'stale', 'expired'])
def test_monitoring_recovery_fails_closed_and_preserves_quarantine(monitoring_run, mode):
    c, bundle, observer, calls, _, nr = monitoring_run
    observer.transform = lambda p: replace(p, ncc_passed=False)
    advance(monitoring_run)
    observer.transform = lambda p: p
    inner = recover(monitoring_run)
    if mode == 'partial':
        observer.complete = False
    elif mode == 'quiescence':
        inner.transform = lambda p: replace(p, remote_operations_stopped=False)
    elif mode == 'network_drift':
        nr[2].transform = lambda p: replace(p, networks=())
    elif mode == 'expired':
        bundle[8]['now'] += timedelta(days=2)
    else:
        observer.transform = lambda p: replace(p, ncc_completed_at=approvals._iso(bundle[8]['now']-timedelta(minutes=6)))
    with pytest.raises((recovery.RecoveryError, approvals.ApprovalError)):
        c.reconcile(bundle[3], ALICE)
    assert c.get(bundle[3], ALICE)['targetFenceQuarantined'] and len(calls) == 1


@pytest.mark.parametrize('mode', ['apply', 'omit', 'duplicate', 'secret', 'target', 'old_ref', 'injection', 'port_bool',
    'plaintext_smtp', 'weak_snmp', 'plaintext_syslog', 'extra', 'ncc_command'])
def test_approved_artifact_cannot_override_manual_modes_or_admit_secrets(setup_dispatch, mode):
    bundle = setup_dispatch
    config = json.loads(artifact_for(bundle[4]))
    ops = config['plan']['operations']
    if mode == 'apply':
        ops[0]['mode'] = 'apply'
        ops[0]['reviewed'] = True
    elif mode == 'omit':
        ops.pop()
    elif mode == 'duplicate':
        ops[-1] = deepcopy(ops[0])
    elif mode == 'secret':
        ops[0]['values']['password'] = 'never-store-this'
    elif mode == 'target':
        config['target']['prism_element_ip'] = '192.0.2.99'
    elif mode == 'old_ref':
        config['target']['pe_credential'] = bundle[4]['credentials']['pe']['name']
    elif mode == 'injection':
        ops[0]['values']['server'] = 'smtp; command'
    elif mode == 'port_bool':
        ops[0]['values']['port'] = True
    elif mode == 'plaintext_smtp':
        ops[0]['values']['security'] = 'none'
    elif mode == 'weak_snmp':
        ops[2]['values']['auth_protocol'] = 'MD5'
    elif mode == 'plaintext_syslog':
        ops[3]['values']['protocol'] = 'udp'
    elif mode == 'ncc_command':
        ops[-1]['values']['command'] = 'execute anything'
    else:
        config['extra'] = True
    data = plans.canonical_json(config).encode()
    intent = deepcopy(bundle[4])
    next(b for b in intent['configuration_bindings'] if b['id'] == 'monitoring')['sha256'] = hashlib.sha256(data).hexdigest()
    graph = plans.build_graph(intent)
    from tests.deployment_credential_fixtures import proof_for as credential_proof
    import deployment_credentials as credentials
    cs = credentials.validate_evidence(credential_proof(intent, graph, bundle[3], approvals._iso(bundle[8]['now'])),
        intent, graph, bundle[3], '11111111-1111-1111-1111-111111111111')
    with pytest.raises(monitoring.MonitoringError):
        monitoring.parse_artifact(data, intent, graph, cs, bundle[3], cs['clusterUuid'])


def test_monitoring_script_mapping_smoke_preserves_manual_and_evidence_only_steps(setup_dispatch):
    import server
    steps, errors = server._build_post_foundation_script_steps('pe-monitoring-baseline', json.loads(artifact_for(setup_dispatch[4])))
    assert not errors and len(steps) == 5
    assert all(s['script'] == '' and s['config'] is None for s in steps)
    assert {s['operation']: s['mode'] for s in steps} == dict.fromkeys(monitoring.MANUAL, 'manual') | {'ncc_health_check': 'evidence'}


def test_monitoring_dispatch_is_single_use(setup_dispatch):
    receipt = reserve(setup_dispatch, 'monitoring')
    invoke(setup_dispatch, receipt, 'monitoring')
    with pytest.raises(approvals.ApprovalError):
        invoke(setup_dispatch, receipt, 'monitoring')
    assert len(setup_dispatch[7]) == 1


@pytest.mark.parametrize('field', ['credential_evidence', 'core_evidence', 'network_evidence'])
def test_dispatch_requires_all_typed_dependency_summaries(setup_dispatch, field):
    import deployment_dispatch as dispatch
    receipt = reserve(setup_dispatch, 'monitoring')
    with pytest.raises(dispatch.DispatchError):
        invoke(setup_dispatch, receipt, 'monitoring', **{field: None})
    assert not setup_dispatch[7]
    assert 'dispatch' not in setup_dispatch[0].get(setup_dispatch[2], ALICE)['stepClaims']['monitoring']


def test_legacy_missing_monitoring_metadata_is_inspectable_but_cannot_authorize_next_step(monitoring_run):
    c, bundle, *_ = monitoring_run
    advance(monitoring_run)
    def historical(doc):
        doc['runs'][bundle[3]]['steps']['monitoring']['evidence'].pop('monitoring')
    c.storage.atomic_update_json(c.path, {}, historical)
    assert c.get(bundle[3], ALICE)['steps']['monitoring']['status'] == 'verified'
    with pytest.raises(controllers.ControllerError, match='monitoring baseline evidence'):
        advance(monitoring_run)


def test_monitoring_journal_corruption_blocks_later_steps(monitoring_run):
    c, bundle, *_ = monitoring_run
    advance(monitoring_run)
    def corrupt(doc):
        doc['runs'][bundle[3]]['steps']['monitoring']['evidence']['monitoring']['nccPassed'] = False
    c.storage.atomic_update_json(c.path, {}, corrupt)
    with pytest.raises(StorageError):
        c.advance(bundle[3], ALICE)
