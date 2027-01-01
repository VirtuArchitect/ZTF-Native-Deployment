"""B04 negative admission, replay and durable authorization tests; no execution."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import multiprocessing
import os
from pathlib import Path
import uuid

import pytest

import deployment_approvals as approvals
import deployment_intent as plans
from storage_backend import FileStorage, PostgresStorage, StorageError
from tests.test_deployment_intent import intent  # reuse the synthetic B03 fixture
from tests.test_api import _create_user, _login

ALICE = {'username': 'alice', 'role': 'admin'}
BOB = {'username': 'bob', 'role': 'admin'}


@pytest.fixture
def clock():
    return {'now': datetime(2026, 10, 14, 12, tzinfo=timezone.utc)}


@pytest.fixture
def service(tmp_path, clock):
    return approvals.DeploymentApprovalService(FileStorage(tmp_path), tmp_path, lambda: clock['now'])


def approved(service, intent):
    graph = plans.build_graph(intent)
    record = service.request(intent, graph, ALICE)
    service.decide(record['id'], 'approved', BOB)
    return record['id'], graph


def launch(service, aid, intent, graph, actor=ALICE):
    return service.launch_claim(aid, intent, graph, approvals.CONFIRMATION, actor)


def claim(service, aid, intent, graph, run, step=0, actor=ALICE):
    item = graph['steps'][step]
    return service.step_claim(aid, intent, graph, run, item['id'], item['input_sha256'], actor)


def test_bindings_freeze_plan_and_every_step_and_return_detached_state(service, intent):
    aid, graph = approved(service, intent)
    record = service.get(aid, ALICE)
    assert record['binding']['planId'] == graph['plan_id']
    assert record['binding']['steps'] == {s['id']: s['input_sha256'] for s in graph['steps']}
    record['binding']['steps'].clear()
    assert len(service.get(aid, ALICE)['binding']['steps']) == 16
    result = launch(service, aid, intent, graph)
    assert result['executionEnabled'] is False
    assert result['graph']['execution_enabled'] is False
    for index in range(16):
        receipt = claim(service, aid, intent, graph, result['run']['id'], index)
        assert receipt['executionEnabled'] is False
    stored = service.get(aid, ALICE)
    assert len(stored['stepClaims']) == 16
    assert [e['action'] for e in stored['events']][:3] == ['requested', 'approved', 'run_claimed']


@pytest.mark.parametrize('mutation', [
    lambda i: i['software'].update(ncc='5.1.1'),
    lambda i: i['hardware']['firmware'].update(bios='1.0.2'),
    lambda i: i['targets']['prism_central'].update(ip='203.0.113.11'),
    lambda i: i['targets']['cluster']['nodes'][0].update(serial='OTHER-SERIAL'),
    lambda i: i['credentials']['pe'].update(version='revision-2'),
    lambda i: i['configuration_bindings'][0].update(sha256='1234567890abcdef'*4),
    lambda i: i['images']['ahv'].update(sha256='abcdef1234567890'*4),
])
def test_changed_valid_inputs_cannot_claim_run_or_step(service, intent, mutation):
    aid, graph = approved(service, intent)
    updated = deepcopy(intent)
    mutation(updated)
    changed_graph = plans.build_graph(updated)
    with pytest.raises(approvals.ApprovalError, match='do not match'):
        launch(service, aid, updated, changed_graph)
    assert service.get(aid, ALICE)['run'] is None
    run = launch(service, aid, intent, graph)['run']['id']
    with pytest.raises(approvals.ApprovalError, match='do not match'):
        claim(service, aid, updated, changed_graph, run)
    assert service.get(aid, ALICE)['stepClaims'] == {}


def test_tampered_graph_rejected_at_request(service, intent):
    graph = plans.build_graph(intent)
    graph['steps'][0]['execution_enabled'] = True
    with pytest.raises(approvals.ApprovalError):
        service.request(intent, graph, ALICE)
    assert not service.path.exists()


@pytest.mark.parametrize('role', ['operator', 'viewer', None])
def test_decision_and_claims_require_administrator(service, intent, role):
    aid, graph = approved(service, intent)
    actor = {'username': 'carol', 'role': role}
    with pytest.raises(approvals.ApprovalError):
        service.decide(aid, 'approved', actor)
    with pytest.raises(approvals.ApprovalError):
        launch(service, aid, intent, graph, actor)
    run = launch(service, aid, intent, graph)['run']['id']
    with pytest.raises(approvals.ApprovalError):
        claim(service, aid, intent, graph, run, actor=actor)


def test_self_approval_pending_rejected_and_wrong_confirmation_never_claim(service, intent):
    graph = plans.build_graph(intent)
    aid = service.request(intent, graph, ALICE)['id']
    with pytest.raises(approvals.ApprovalError, match='Self-approval'):
        service.decide(aid, 'approved', ALICE)
    with pytest.raises(approvals.ApprovalError, match='not approved'):
        launch(service, aid, intent, graph)
    service.decide(aid, 'rejected', BOB)
    with pytest.raises(approvals.ApprovalError, match='not approved'):
        launch(service, aid, intent, graph)
    aid, graph = approved(service, intent)
    with pytest.raises(approvals.ApprovalError, match='confirmation'):
        service.launch_claim(aid, intent, graph, 'wrong', ALICE)
    assert service.get(aid, ALICE)['run'] is None


def test_expiry_rechecked_at_decision_launch_and_each_step(service, intent, clock):
    graph = plans.build_graph(intent)
    pending = service.request(intent, graph, ALICE)['id']
    aid, graph = approved(service, intent)
    launched = launch(service, aid, intent, graph)
    second, _ = approved(service, intent)
    clock['now'] += timedelta(hours=24)
    with pytest.raises(approvals.ApprovalError, match='expired'):
        service.decide(pending, 'approved', BOB)
    with pytest.raises(approvals.ApprovalError, match='expired'):
        launch(service, second, intent, graph)
    with pytest.raises(approvals.ApprovalError, match='expired'):
        claim(service, aid, intent, graph, launched['run']['id'])


def test_expiry_during_binding_validation_cannot_consume_a_claim(service, intent, clock, monkeypatch):
    aid, graph = approved(service, intent)
    expiry = datetime.fromisoformat(service.get(aid, ALICE)['expiresAt'].replace('Z', '+00:00'))
    clock['now'] = expiry - timedelta(milliseconds=1)
    original = service._same_plan
    def slow_validation(*args):
        original(*args)
        clock['now'] += timedelta(milliseconds=2)
    monkeypatch.setattr(service, '_same_plan', slow_validation)
    with pytest.raises(approvals.ApprovalError, match='expired'):
        launch(service, aid, intent, graph)
    assert service.get(aid, ALICE)['run'] is None


@pytest.mark.parametrize('expiry', [None, 'bad', '2026-10-14T13:00:00',
                                   '2026-10-16T12:00:00Z', '2026-10-14T11:00:00Z'])
def test_missing_naive_malformed_or_extended_expiry_fails_closed(service, intent, expiry):
    aid, graph = approved(service, intent)
    def corrupt(document):
        document['requests'][aid]['expiresAt'] = expiry
    service.storage.atomic_update_json(service.path, {}, corrupt)
    with pytest.raises(approvals.ApprovalError):
        launch(service, aid, intent, graph)


def test_revoke_blocks_unconsumed_steps_and_cannot_be_reapproved(service, intent):
    aid, graph = approved(service, intent)
    run = launch(service, aid, intent, graph)['run']['id']
    claim(service, aid, intent, graph, run)
    service.revoke(aid, BOB)
    with pytest.raises(approvals.ApprovalError, match='not approved'):
        claim(service, aid, intent, graph, run, 1)
    with pytest.raises(approvals.ApprovalError):
        service.decide(aid, 'approved', BOB)
    assert len(service.get(aid, ALICE)['stepClaims']) == 1


def test_replay_wrong_run_wrong_actor_digest_and_order_rejected(service, intent):
    aid, graph = approved(service, intent)
    run = launch(service, aid, intent, graph)['run']['id']
    with pytest.raises(approvals.ApprovalError, match='already claimed'):
        launch(service, aid, intent, graph)
    with pytest.raises(approvals.ApprovalError):
        claim(service, aid, intent, graph, 'other-run')
    with pytest.raises(approvals.ApprovalError):
        claim(service, aid, intent, graph, run, actor=BOB)
    with pytest.raises(approvals.ApprovalError, match='scope'):
        service.step_claim(aid, intent, graph, run, 'preflight', '0'*64, ALICE)
    with pytest.raises(approvals.ApprovalError, match='Predecessor'):
        claim(service, aid, intent, graph, run, 1)
    claim(service, aid, intent, graph, run)
    with pytest.raises(approvals.ApprovalError, match='consumed'):
        claim(service, aid, intent, graph, run)
    assert len(service.get(aid, ALICE)['stepClaims']) == 1


def test_restart_does_not_reset_consumption(service, intent, clock):
    aid, graph = approved(service, intent)
    run = launch(service, aid, intent, graph)['run']['id']
    claim(service, aid, intent, graph, run)
    reloaded = approvals.DeploymentApprovalService(FileStorage(service.path.parent), service.path.parent,
                                                   lambda: clock['now'])
    with pytest.raises(approvals.ApprovalError, match='already claimed'):
        launch(reloaded, aid, intent, graph)
    with pytest.raises(approvals.ApprovalError, match='consumed'):
        claim(reloaded, aid, intent, graph, run)


def test_concurrent_launch_and_step_claims_have_one_winner(service, intent, clock):
    aid, graph = approved(service, intent)
    def compete(kind, run=None):
        other = approvals.DeploymentApprovalService(FileStorage(service.path.parent), service.path.parent,
                                                    lambda: clock['now'])
        try:
            return launch(other, aid, intent, graph) if kind == 'run' else claim(other, aid, intent, graph, run)
        except approvals.ApprovalError:
            return None
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: compete('run'), range(8)))
    winners = [r for r in results if r]
    assert len(winners) == 1
    run = winners[0]['run']['id']
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: compete('step', run), range(8)))
    assert sum(r is not None for r in results) == 1


def _process_launch(directory, aid, intent, graph, now, result_queue):
    service = approvals.DeploymentApprovalService(FileStorage(Path(directory)), Path(directory), lambda: now)
    try:
        launch(service, aid, intent, graph)
        result_queue.put('claimed')
    except approvals.ApprovalError:
        result_queue.put('denied')


def test_file_replay_protection_across_processes(service, intent, clock):
    aid, graph = approved(service, intent)
    context = multiprocessing.get_context('spawn')
    results = context.Queue()
    processes = [context.Process(target=_process_launch,
                 args=(str(service.path.parent), aid, intent, graph, clock['now'], results)) for _ in range(2)]
    for process in processes:
        process.start()
    try:
        outcomes = [results.get(timeout=20) for _ in processes]
        assert sorted(outcomes) == ['claimed', 'denied']
        for process in processes:
            process.join(timeout=5)
            assert process.exitcode == 0
    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)
        results.close()


def test_corrupt_file_and_store_capacity_fail_closed(service, intent, monkeypatch):
    service.path.write_text('{corrupt-state', encoding='utf-8')
    with pytest.raises(StorageError):
        service.request(intent, plans.build_graph(intent), ALICE)
    assert service.path.read_text() == '{corrupt-state'
    service.path.unlink()  # isolated fixture only
    monkeypatch.setattr(approvals, 'MAX_REQUESTS', 1)
    aid, graph = approved(service, intent)
    with pytest.raises(approvals.ApprovalError, match='capacity'):
        service.request(intent, graph, ALICE)
    assert launch(service, aid, intent, graph)['run']


def _api_request(client, headers, intent):
    graph = plans.build_graph(intent)
    response = client.post('/api/deployment-approvals', headers=headers,
                           json={'intent': intent, 'graph': graph})
    assert response.status_code == 201
    return response.get_json()['id'], graph


def test_api_smoke_approval_claim_replay_and_legacy_guards(client, auth_headers, intent, monkeypatch):
    import server
    _create_user(client, auth_headers, 'reviewer', 'admin')
    reviewer = _login(client, 'reviewer')
    monkeypatch.setattr(server._job_manager, 'submit', lambda *a, **k: pytest.fail('job submission'))
    aid, graph = _api_request(client, auth_headers, intent)
    root = '/api/deployment-approvals/' + aid
    assert client.post(root+'/approve', json={}, headers=auth_headers).status_code == 403
    assert client.post(root+'/approve', json={}, headers=reviewer).status_code == 200
    body = {'intent': intent, 'graph': graph, 'destructiveConfirmation': approvals.CONFIRMATION}
    response = client.post(root+'/launch-claim', json=body, headers=auth_headers)
    assert response.status_code == 200
    run = response.get_json()['run']['id']
    assert client.post(root+'/launch-claim', json=body, headers=auth_headers).status_code == 409
    step = graph['steps'][0]
    body = {'intent': intent, 'graph': graph, 'runId': run,
            'stepId': step['id'], 'stepInputSha256': step['input_sha256']}
    result = client.post(root+'/step-claim', json=body, headers=auth_headers)
    assert result.status_code == 200 and result.get_json()['executionEnabled'] is False
    assert client.post(root+'/step-claim', json=body, headers=auth_headers).status_code == 409
    # B04 records are not approvals accepted by old workflow execution routes.
    error, _ = server._validate_workflow_approval({'workflow': 'config-cluster', 'approvalId': aid})
    assert error
    assert server._approval_automation_error('cluster-create-foundation-vm')
    assert server._approval_automation_error('post-foundation-baseline')


def test_api_roles_visibility_ownership_and_no_client_actor_override(client, auth_headers, intent):
    _create_user(client, auth_headers, 'operator-one', 'operator')
    _create_user(client, auth_headers, 'operator-two', 'operator')
    _create_user(client, auth_headers, 'viewer-one', 'viewer')
    operator = _login(client, 'operator-one')
    other = _login(client, 'operator-two')
    viewer = _login(client, 'viewer-one')
    aid, graph = _api_request(client, operator, intent)
    root = '/api/deployment-approvals/' + aid
    assert client.get(root, headers=operator).status_code == 200
    assert client.get(root, headers=other).status_code == 403
    assert client.get(root, headers=viewer).status_code == 403
    assert client.get(root).status_code == 401
    assert client.post(root+'/approve', json={}, headers=operator).status_code == 403
    assert client.post('/api/deployment-approvals', headers=viewer,
                       json={'intent': intent, 'graph': graph}).status_code == 403
    assert client.post('/api/deployment-approvals', headers=operator,
                       json={'intent': intent, 'graph': graph, 'requestedBy': 'admin'}).status_code == 400


def test_api_changed_inputs_expiry_revocation_and_disabled_general_policy(client, auth_headers, intent):
    import server
    _create_user(client, auth_headers, 'reviewer', 'admin')
    reviewer = _login(client, 'reviewer')
    assert client.post('/api/settings', json={'approvalRequiredWorkflows': []}, headers=auth_headers).status_code == 200
    aid, graph = _api_request(client, auth_headers, intent)
    root = '/api/deployment-approvals/'+aid
    body = {'intent': intent, 'graph': graph, 'destructiveConfirmation': approvals.CONFIRMATION}
    # General direct-workflow policy cannot disable independent B04 approval.
    assert client.post(root+'/launch-claim', json=body, headers=auth_headers).status_code == 403
    assert client.post(root+'/approve', json={}, headers=reviewer).status_code == 200
    changed = deepcopy(intent)
    changed['software']['ncc'] = '5.1.1'
    assert client.post(root+'/launch-claim', headers=auth_headers,
                       json={**body, 'intent': changed, 'graph': plans.build_graph(changed)}).status_code == 409
    launched = client.post(root+'/launch-claim', json=body, headers=auth_headers)
    assert launched.status_code == 200
    assert client.post(root+'/revoke', json={}, headers=reviewer).status_code == 200
    step = graph['steps'][0]
    assert client.post(root+'/step-claim', headers=auth_headers,
                       json={'intent': intent, 'graph': graph, 'runId': launched.get_json()['run']['id'],
                             'stepId': step['id'], 'stepInputSha256': step['input_sha256']}).status_code == 403
    pending, _ = _api_request(client, auth_headers, intent)
    def expire(document):
        document['requests'][pending]['expiresAt'] = datetime.now(timezone.utc).isoformat()
    server._storage.atomic_update_json(server.CONFIG_DIR/'deployment-approvals.json', {}, expire)
    assert client.post('/api/deployment-approvals/'+pending+'/approve', json={}, headers=reviewer).status_code == 403


@pytest.mark.parametrize('body', [b'{"intent":1,"intent":2,"graph":{}}', b'{"password":"NEVER-ECHO"',
                                b'[]', b'{"expiresAt":"NEVER-ECHO"}', b'\xff'])
def test_api_bad_requests_reject_without_echo(client, auth_headers, body):
    response = client.post('/api/deployment-approvals', headers=auth_headers,
                           data=body, content_type='application/json')
    assert response.status_code == 400
    assert 'NEVER-ECHO' not in response.get_data(as_text=True)


def test_api_corrupt_storage_and_body_limit_fail_closed(client, auth_headers, intent):
    import server
    path = server.CONFIG_DIR / 'deployment-approvals.json'
    path.write_text('{bad-state', encoding='utf-8')
    response = client.post('/api/deployment-approvals', headers=auth_headers,
                           json={'intent': intent, 'graph': plans.build_graph(intent)})
    assert response.status_code == 503
    assert str(path) not in response.get_data(as_text=True)
    assert client.post('/api/deployment-approvals', headers=auth_headers,
                       data=b' '*(plans.MAX_BYTES+1), content_type='application/json').status_code == 413


@pytest.mark.skipif(not os.environ.get('ZTF_TEST_DATABASE_URL'), reason='ZTF_TEST_DATABASE_URL not set')
def test_live_postgres_atomic_claim_replay_and_restart(intent, tmp_path):
    storage = PostgresStorage(os.environ['ZTF_TEST_DATABASE_URL'])
    service = approvals.DeploymentApprovalService(storage, tmp_path)
    service.path = Path('pytest-deployment-approvals-'+str(uuid.uuid4())+'.json')
    try:
        aid, graph = approved(service, intent)
        def contender(_):
            try:
                launch(service, aid, intent, graph)
                return True
            except approvals.ApprovalError:
                return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            assert sum(pool.map(contender, range(4))) == 1
        reloaded = approvals.DeploymentApprovalService(storage, tmp_path)
        reloaded.path = service.path
        with pytest.raises(approvals.ApprovalError):
            launch(reloaded, aid, intent, graph)
    finally:
        with storage._connect() as conn:
            conn.execute('delete from ztf_documents where name = %s', (service.path.name,))
