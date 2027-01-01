"""B06 durable execution/verification tests; mock providers, no infrastructure."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import threading

import pytest

import deployment_approvals as approvals
import deployment_controller as controllers
import deployment_formation as formation
from storage_backend import FileStorage, StorageError
from tests.test_deployment_dispatch import setup_dispatch, ALICE, BOB
from tests.test_deployment_intent import intent
from tests.test_api import _create_user, _login
from tests.deployment_credential_fixtures import proof_for
from tests.deployment_core_fixtures import proof_for as core_proof
from tests.deployment_network_fixtures import proof_for as network_proof
from tests.deployment_monitoring_fixtures import proof_for as monitoring_proof
from tests.deployment_security_fixtures import proof_for as security_proof
from tests.deployment_certificate_fixtures import proof_for as certificate_proof
from tests.deployment_hardware_fixtures import proof_for as hardware_proof
from tests.deployment_registration_fixtures import proof_for as registration_proof
from tests.deployment_lifecycle_fixtures import proof_for as readiness_proof
from tests.deployment_workload_fixtures import proof_for as workload_proof


class Verifier:
    def __init__(self, clock=None):
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def verify(self, intent, graph, run_id, step_id):
        step = next(s for s in graph['steps'] if s['id'] == step_id)
        proof = formation.FormationEvidence(formation.CONTRACT, '11111111-1111-1111-1111-111111111111',
            graph['target_scope_sha256'], approvals._iso(self.clock()), 'a'*64) if step_id in formation.FORMATION_STEPS | {'credentials', 'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'} else None
        lifecycle = proof_for(intent, graph, run_id, approvals._iso(self.clock())) if step_id == 'credentials' else None
        baseline = core_proof(intent, graph, run_id, approvals._iso(self.clock())) if step_id == 'core_baseline' else None
        network = network_proof(intent, graph, run_id, approvals._iso(self.clock())) if step_id == 'network_baseline' else None
        monitoring = monitoring_proof(intent, graph, run_id, approvals._iso(self.clock())) if step_id == 'monitoring' else None
        security = security_proof(intent, graph, run_id, approvals._iso(self.clock())) if step_id == 'identity_security' else None
        certificates = certificate_proof(intent, graph, run_id, approvals._iso(self.clock())) if step_id == 'certificates' else None
        hardware = hardware_proof(intent, graph, run_id, approvals._iso(self.clock())) if step_id == 'hardware_oob' else None
        registration = registration_proof(intent, graph, run_id, approvals._iso(self.clock())) if step_id == 'pc_registration' else None
        readiness = readiness_proof(intent, graph, run_id, approvals._iso(self.clock())) if step_id == 'lifecycle_readiness' else None
        workload = workload_proof(intent, graph, run_id, approvals._iso(self.clock())) if step_id == 'workload_standards' else None
        return controllers.Verification(run_id, step_id, step['input_sha256'], f'evidence:{step_id}', proof, lifecycle, baseline, network, monitoring, security, certificates, hardware, registration, readiness, workload)


@pytest.fixture
def controller(setup_dispatch, tmp_path):
    service, dispatcher, aid, run, intent, graph, runtime, calls, clock = setup_dispatch

    def execute(command):
        assert runtime.active
        calls.append(command)
        return {'status': 'success'}

    dispatcher.foundation = execute
    dispatcher.post_deployment = execute
    dispatcher.identity_security = execute
    dispatcher.lifecycle_readiness = execute
    dispatcher.workload_standards = execute
    result = controllers.DeploymentController(FileStorage(tmp_path), tmp_path, service,
        lambda run_id, actor: dispatcher, Verifier(lambda: clock['now']), lambda: clock['now'])
    result.create(aid, run, intent, graph, ALICE)
    return result


def test_create_is_durable_idempotent_detached_and_cannot_change_inputs(controller, setup_dispatch, tmp_path):
    _, _, aid, run, intent, graph, *_ = setup_dispatch
    first = controller.get(run, ALICE)
    assert first['status'] == 'pending'
    assert all(s['status'] == 'pending' for s in first['steps'].values())
    assert controller.create(aid, run, intent, graph, ALICE) == first
    reordered = deepcopy(intent)
    reordered['configuration_bindings'].reverse()
    reordered['requirements'].reverse()
    assert controller.create(aid, run, reordered, graph, ALICE) == first
    first['steps']['preflight']['status'] = 'verified'
    reloaded = controllers.DeploymentController(FileStorage(tmp_path), tmp_path, setup_dispatch[0])
    assert reloaded.get(run, ALICE)['steps']['preflight']['status'] == 'pending'
    changed = deepcopy(intent)
    changed['software']['ncc'] = '5.2.0'
    from deployment_intent import build_graph
    with pytest.raises(approvals.ApprovalError):
        controller.create(aid, run, changed, build_graph(changed), ALICE)
    assert not setup_dispatch[7]


def test_reserved_state_is_written_before_verifier_and_handler(controller, setup_dispatch):
    run = setup_dispatch[3]
    original = controller.verifier.verify

    def verify(intent, graph, run_id, step_id):
        state = controller.get(run_id, ALICE)
        assert state['status'] == 'running'
        assert state['steps'][step_id]['status'] == 'running'
        assert state['steps'][step_id]['receiptId']
        return original(intent, graph, run_id, step_id)

    controller.verifier.verify = verify
    state = controller.advance(run, ALICE)
    assert state['status'] == 'pending'
    assert state['steps']['preflight']['status'] == 'verified'
    assert not setup_dispatch[7]
    state = controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)
    assert state['steps']['create_cluster']['status'] == 'verified'
    assert state['steps']['create_cluster']['handlerResult'] == {'status': 'success'}
    assert state['steps']['create_cluster']['evidence']['runId'] == run
    assert len(setup_dispatch[7]) == 1
    assert state['graph']['execution_enabled'] is False


def test_default_providers_block_without_dispatch_and_explicit_retry_preserves_attempts(controller, setup_dispatch):
    run = setup_dispatch[3]
    verifier = controller.verifier
    controller.verifier = None
    blocked = controller.advance(run, ALICE)
    assert blocked['status'] == 'blocked'
    assert not setup_dispatch[7]
    with pytest.raises(controllers.ControllerError):
        controller.advance(run, ALICE)
    controller.verifier = verifier
    controller.retry_blocked(run, ALICE)
    result = controller.advance(run, ALICE)
    assert result['steps']['preflight']['status'] == 'verified'
    assert len(result['steps']['preflight']['attempts']) == 2


def test_candidate_control_never_becomes_a_successful_noop(controller, setup_dispatch):
    run = setup_dispatch[3]
    controller.advance(run, ALICE)
    controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)
    controller.advance(run, ALICE)
    result = controller.advance(run, ALICE)
    assert result['status'] == 'blocked'
    assert result['steps']['credentials']['status'] == 'blocked'
    assert result['steps']['core_baseline']['status'] == 'pending'
    assert len(setup_dispatch[7]) == 1


@pytest.mark.parametrize('failure', ['invalid_evidence', 'wrong_run', 'job_failed', 'exception'])
def test_job_success_never_substitutes_for_independent_verification(controller, setup_dispatch, failure):
    run = setup_dispatch[3]
    controller.advance(run, ALICE)
    original = controller.verifier.verify
    if failure == 'invalid_evidence':
        controller.verifier.verify = lambda *a: {'status': 'success'}
    elif failure == 'wrong_run':
        controller.verifier.verify = lambda *a: controllers.Verification('other', 'create_cluster', 'bad', 'evidence')
    elif failure == 'exception':
        controller.verifier.verify = lambda *a: (_ for _ in ()).throw(ValueError('secret-provider-detail'))
    else:
        setup_dispatch[1].foundation = lambda command: {'status': 'failed'}
    result = controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)
    assert result['status'] == 'uncertain'
    assert result['steps']['create_cluster']['evidence'] is None
    assert result['steps']['verify_formation']['status'] == 'pending'
    assert 'secret-provider-detail' not in json.dumps(result)
    with pytest.raises(controllers.ControllerError):
        controller.retry_blocked(run, ALICE)
    with pytest.raises(controllers.ControllerError):
        controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)


@pytest.mark.parametrize('failure', ['revoked', 'expired', 'other_actor', 'operator'])
def test_approval_and_actor_gates_survive_controller_creation(controller, setup_dispatch, failure):
    service, _, aid, run, _, _, _, calls, clock = setup_dispatch
    actor = ALICE
    if failure == 'revoked':
        service.revoke(aid, BOB)
    elif failure == 'expired':
        clock['now'] += timedelta(days=1)
    elif failure == 'other_actor':
        actor = BOB
    else:
        actor = {'username': 'alice', 'role': 'operator'}
    with pytest.raises((controllers.ControllerError, approvals.ApprovalError)):
        controller.advance(run, actor)
    assert controller.get(run, ALICE)['status'] == 'pending'
    assert not calls


def test_revocation_during_verification_prevents_next_step(controller, setup_dispatch):
    service, _, aid, run, *_ = setup_dispatch
    original = controller.verifier.verify

    def verify(*args):
        service.revoke(aid, BOB)
        return original(*args)

    controller.verifier.verify = verify
    result = controller.advance(run, ALICE)
    assert result['status'] == 'blocked'
    assert result['steps']['preflight']['evidence'] is None
    assert result['steps']['create_cluster']['status'] == 'pending'


def test_restart_retains_running_attempt_and_never_replays(controller, setup_dispatch, tmp_path):
    run = setup_dispatch[3]

    class ProcessDied(BaseException):
        pass

    controller.verifier.verify = lambda *a: (_ for _ in ()).throw(ProcessDied())
    with pytest.raises(ProcessDied):
        controller.advance(run, ALICE)
    reloaded = controllers.DeploymentController(FileStorage(tmp_path), tmp_path, setup_dispatch[0])
    state = reloaded.get(run, ALICE)
    assert state['status'] == 'running'
    with pytest.raises(controllers.ControllerError):
        reloaded.advance(run, ALICE)
    attempt = state['steps']['preflight']['attempt']['id']
    with pytest.raises(controllers.ControllerError):
        reloaded.mark_interrupted(run, 'wrong-attempt', ALICE)
    result = reloaded.mark_interrupted(run, attempt, ALICE)
    assert result['status'] == 'uncertain'
    assert not setup_dispatch[7]


def test_concurrent_advances_reserve_only_one_step(controller, setup_dispatch):
    run = setup_dispatch[3]
    entered, release = threading.Event(), threading.Event()
    original = controller.verifier.verify

    def verify(*args):
        entered.set()
        assert release.wait(10)
        return original(*args)

    controller.verifier.verify = verify
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(controller.advance, run, ALICE)
        assert entered.wait(10)
        try:
            with pytest.raises(controllers.ControllerError):
                controller.advance(run, ALICE)
        finally:
            release.set()
        result = first.result(timeout=10)
    assert result['steps']['preflight']['status'] == 'verified'
    assert len(result['steps']['preflight']['attempts']) == 1


def test_stale_worker_cannot_overwrite_interrupted_state(controller, setup_dispatch):
    run = setup_dispatch[3]
    entered, release = threading.Event(), threading.Event()
    original = controller.verifier.verify

    def verify(*args):
        entered.set()
        assert release.wait(10)
        return original(*args)

    controller.verifier.verify = verify
    with ThreadPoolExecutor(max_workers=1) as pool:
        worker = pool.submit(controller.advance, run, ALICE)
        assert entered.wait(10)
        attempt = controller.get(run, ALICE)['steps']['preflight']['attempt']['id']
        controller.mark_interrupted(run, attempt, ALICE)
        release.set()
        with pytest.raises(controllers.ControllerError, match='stale completion'):
            worker.result(timeout=10)
    assert controller.get(run, ALICE)['status'] == 'uncertain'


def test_stop_before_advance_and_during_runtime_admission(controller, setup_dispatch):
    run = setup_dispatch[3]
    controller.advance(run, ALICE)
    setup_dispatch[6].context_check = lambda: controller.stop(run, ALICE)
    result = controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)
    assert result['status'] == 'stopped'
    assert result['stopRequested'] is True
    assert not setup_dispatch[7]
    assert 'dispatch' not in setup_dispatch[0].get(setup_dispatch[2], ALICE)['stepClaims']['create_cluster']
    with pytest.raises(controllers.ControllerError):
        controller.advance(run, ALICE)
    with pytest.raises(controllers.ControllerError):
        controller.retry_blocked(run, ALICE)


def test_stop_during_handler_records_current_outcome_but_does_not_advance(controller, setup_dispatch):
    run = setup_dispatch[3]
    controller.advance(run, ALICE)

    def handler(command):
        controller.stop(run, ALICE)
        return {'status': 'success'}

    setup_dispatch[1].foundation = handler
    result = controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)
    assert result['status'] == 'stopped'
    assert result['steps']['create_cluster']['status'] == 'verified'
    assert result['steps']['verify_formation']['status'] == 'pending'


def test_corrupt_state_fails_closed_and_does_not_rewrite(controller, setup_dispatch):
    path = controller.path
    path.write_text('{invalid-secret-state', encoding='utf-8')
    with pytest.raises(StorageError):
        controller.advance(setup_dispatch[3], ALICE)
    assert path.read_text() == '{invalid-secret-state'
    assert not setup_dispatch[7]


def test_state_write_failure_prevents_external_effects(controller, setup_dispatch, monkeypatch):
    import storage_backend
    monkeypatch.setattr(storage_backend, '_write_durable_document',
                        lambda *a: (_ for _ in ()).throw(OSError('write failed')))
    with pytest.raises((StorageError, OSError)):
        controller.advance(setup_dispatch[3], ALICE)
    assert not setup_dispatch[7]


def test_commit_failure_after_effect_retains_running_state_and_spent_dispatch(controller, setup_dispatch, tmp_path, monkeypatch):
    run = setup_dispatch[3]
    controller.advance(run, ALICE)
    atomic = controller.storage.atomic_update_json

    def fail_final_commit(path, default, update):
        def guarded(document):
            result = update(document)
            if document['runs'][run]['steps']['create_cluster']['status'] == 'verified':
                raise StorageError('simulated final commit failure')
            return result
        return atomic(path, default, guarded)

    monkeypatch.setattr(controller.storage, 'atomic_update_json', fail_final_commit)
    with pytest.raises(StorageError):
        controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)
    reloaded = controllers.DeploymentController(FileStorage(tmp_path), tmp_path, setup_dispatch[0])
    assert reloaded.get(run, ALICE)['steps']['create_cluster']['status'] == 'running'
    assert 'dispatch' in setup_dispatch[0].get(setup_dispatch[2], ALICE)['stepClaims']['create_cluster']
    with pytest.raises(controllers.ControllerError):
        reloaded.advance(run, ALICE)
    assert len(setup_dispatch[7]) == 1


def test_two_controller_instances_cannot_advance_the_same_run(controller, setup_dispatch, tmp_path):
    run = setup_dispatch[3]
    entered, release = threading.Event(), threading.Event()
    original = controller.verifier.verify

    def verify(*args):
        entered.set()
        assert release.wait(10)
        return original(*args)

    controller.verifier.verify = verify
    second = controllers.DeploymentController(FileStorage(tmp_path), tmp_path, setup_dispatch[0])
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(controller.advance, run, ALICE)
        assert entered.wait(10)
        try:
            with pytest.raises(controllers.ControllerError):
                second.advance(run, ALICE)
        finally:
            release.set()
        assert first.result(timeout=10)['steps']['preflight']['status'] == 'verified'


@pytest.mark.parametrize('mutation', ['graph', 'step_digest', 'unbound_evidence', 'premature_completion'])
def test_tampered_persisted_state_never_advances(controller, setup_dispatch, mutation):
    run = setup_dispatch[3]

    def tamper(document):
        record = document['runs'][run]
        if mutation == 'graph':
            record['graph']['steps'][1]['depends_on'] = []
        elif mutation == 'step_digest':
            record['steps']['preflight']['inputSha256'] = 'bad'
        elif mutation == 'premature_completion':
            record['status'] = 'verified'
        else:
            record['steps']['preflight'].update(status='verified', evidence={
                'runId': 'other-run', 'stepId': 'preflight', 'inputSha256': 'bad'})
    controller.storage.atomic_update_json(controller.path, {}, tamper)
    with pytest.raises(StorageError):
        controller.advance(run, ALICE)
    assert not setup_dispatch[7]


def _api_run(client, headers, intent):
    from deployment_intent import build_graph
    graph = build_graph(intent)
    response = client.post('/api/deployment-approvals', json={'intent': intent, 'graph': graph}, headers=headers)
    assert response.status_code == 201
    aid = response.get_json()['id']
    reviewer = _login(client, 'reviewer')
    assert client.post(f'/api/deployment-approvals/{aid}/approve', json={}, headers=reviewer).status_code == 200
    launched = client.post(f'/api/deployment-approvals/{aid}/launch-claim', headers=headers,
        json={'intent': intent, 'graph': graph, 'destructiveConfirmation': approvals.CONFIRMATION})
    assert launched.status_code == 200
    run = launched.get_json()['run']['id']
    return {'approvalId': aid, 'runId': run, 'intent': intent, 'graph': graph}


def test_api_smoke_create_read_stop_and_no_execution_endpoint(client, auth_headers, intent, monkeypatch):
    import server
    _create_user(client, auth_headers, 'reviewer', 'admin')
    data = _api_run(client, auth_headers, intent)
    monkeypatch.setattr(server._job_manager, 'submit', lambda *a, **k: pytest.fail('unexpected job'))
    result = client.post('/api/deployment-runs', headers=auth_headers, json=data)
    assert result.status_code == 201
    assert result.get_json()['executionEnabled'] is False
    root = '/api/deployment-runs/' + data['runId']
    assert client.get(root, headers=auth_headers).get_json()['status'] == 'pending'
    assert client.post('/api/deployment-runs', headers=auth_headers, json=data).get_json()['id'] == data['runId']
    # The application's SPA fallback can respond 405 to unknown POST paths.
    assert client.post(root+'/advance', headers=auth_headers, json={}).status_code in {404, 405}
    assert not any(rule.rule == '/api/deployment-runs/<run_id>/advance' for rule in server.app.url_map.iter_rules())
    assert client.post(root+'/stop', headers=auth_headers, json={}).get_json()['status'] == 'stopped'
    assert client.get(root).status_code == 401
    assert client.get(root, headers=_login(client, 'reviewer')).status_code == 403
    _create_user(client, auth_headers, 'operator-one', 'operator')
    operator = _login(client, 'operator-one')
    assert client.post('/api/deployment-runs', headers=operator, json=data).status_code == 403
    assert client.get(root, headers=operator).status_code == 403
    assert client.post(root+'/stop', headers=operator, json={}).status_code == 403
    assert client.post(root+'/stop', headers=auth_headers, json={'actor': 'override'}).status_code == 400


def test_api_corrupt_storage_and_bad_body_do_not_echo(client, auth_headers, intent):
    import server
    path = server.CONFIG_DIR / 'deployment-runs.json'
    path.write_text('{private-state', encoding='utf-8')
    result = client.get('/api/deployment-runs/unknown', headers=auth_headers)
    assert result.status_code == 503
    assert 'private-state' not in result.get_data(as_text=True)
    assert str(path) not in result.get_data(as_text=True)
    result = client.post('/api/deployment-runs', headers=auth_headers,
        data=b'{"runId":"NEVER-ECHO","runId":2}', content_type='application/json')
    assert result.status_code == 400 and 'NEVER-ECHO' not in result.get_data(as_text=True)
