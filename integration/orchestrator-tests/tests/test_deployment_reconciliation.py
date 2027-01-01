"""B08 trusted-evidence recovery tests; no Foundation/Prism/credential mutation."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import json
import os
from pathlib import Path
import threading
import uuid

import pytest

import deployment_approvals as approvals
import deployment_controller as controllers
import deployment_locks as locks
import deployment_reconciliation as recovery
import deployment_formation as formation
from storage_backend import FileStorage, PostgresStorage, StorageError
from tests.test_deployment_controller import controller, Verifier
from tests.test_deployment_dispatch import setup_dispatch, intent, ALICE, BOB
from tests.test_deployment_locks import another_run


class EvidenceProvider:
    def __init__(self, controller, outcome='verified'):
        self.controller = controller
        self.outcome = outcome
        self.transform = lambda proof: proof
        self.check_callback = lambda: None
        self.enter_callback = lambda request, record: None
        self.active = False
        self.requests = []
        self.close_error = False

    @contextmanager
    def inspect(self, request, record):
        self.requests.append(request)
        self.enter_callback(request, record)
        required = [s for s in record['graph']['steps'] if record['steps'][s['id']]['status'] == 'verified' or
                    (s['id'] == request.step_id and self.outcome == 'verified')]
        formed = formation.FormationEvidence(formation.CONTRACT, '11111111-1111-1111-1111-111111111111',
            record['graph']['target_scope_sha256'], self.controller._now(), 'a'*64)
        reads = tuple(recovery.StepReadback(s['id'], s['input_sha256'], f'readback:{s["id"]}',
            formed if s['id'] in formation.FORMATION_STEPS else None) for s in required)
        proof = recovery.RecoveryEvidence(request, 'proof:'+request.id, self.controller._now(),
            True, True, True, True, True, True, True, self.outcome,
            reads if request.action == 'resume' else ())
        provider = self

        class Lease:
            evidence = provider.transform(proof)

            def check(self):
                assert provider.active
                return provider.check_callback()

        self.active = True
        try:
            yield Lease()
        finally:
            self.active = False
            if self.close_error:
                raise RuntimeError('private provider cleanup details')


def uncertain(controller, bundle):
    run = bundle[3]
    controller.advance(run, ALICE)
    original = controller.verifier
    controller.verifier = type('FailedVerifier', (), {'verify': lambda *a: (_ for _ in ()).throw(ValueError())})()
    result = controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)
    controller.verifier = original
    assert result['status'] == 'uncertain'
    return result


@pytest.fixture
def recoverable(controller, setup_dispatch):
    uncertain(controller, setup_dispatch)
    controller.reconciler = EvidenceProvider(controller)
    return controller


def test_verified_resume_rechecks_predecessors_rotates_fence_and_never_replays_mutation(recoverable, setup_dispatch):
    controller, run = recoverable, setup_dispatch[3]
    original = controller.get(run, ALICE)
    captured = setup_dispatch[7][0].fence
    result = controller.reconcile(run, ALICE)
    assert result['status'] == 'pending'
    assert result['steps']['create_cluster']['status'] == 'verified'
    assert result['steps']['preflight']['evidence']['evidenceId'] == 'readback:preflight'
    assert result['targetFence']['generation'] > original['targetFence']['generation']
    assert result['targetFenceQuarantined'] is False
    assert result['reconciliations'][-1]['status'] == 'applied'
    assert len(setup_dispatch[7]) == 1
    with pytest.raises((locks.FenceError, controllers.ControllerError)):
        captured.before_mutation()
    result = controller.advance(run, ALICE)  # Next verifier, never image_nodes again.
    assert result['steps']['verify_formation']['status'] == 'verified'
    assert len(setup_dispatch[7]) == 1


def test_interrupted_running_attempt_is_quarantined_before_provider_inspection(controller, setup_dispatch):
    class ProcessDied(BaseException):
        pass
    run = setup_dispatch[3]
    controller.verifier.verify = lambda *a: (_ for _ in ()).throw(ProcessDied())
    with pytest.raises(ProcessDied):
        controller.advance(run, ALICE)
    provider = EvidenceProvider(controller, 'not_started')

    def inspect(request, record):
        state = controller.get(run, ALICE)
        assert state['status'] == 'uncertain'
        assert state['targetFenceQuarantined'] is True
        assert request.attempt_id == state['steps']['preflight']['attempt']['id']
    provider.enter_callback = inspect
    controller.reconciler = provider
    result = controller.reconcile(run, ALICE)
    assert result['status'] == 'pending'
    assert result['steps']['preflight']['attempt'] is None
    assert len(result['steps']['preflight']['attempts']) == 1


def test_unspent_not_started_resume_adopts_original_b04_receipt_without_reset(controller, setup_dispatch):
    run = setup_dispatch[3]
    controller.advance(run, ALICE)
    runtime = setup_dispatch[1].runtime
    setup_dispatch[1].runtime = None
    blocked = controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)
    old_receipt = blocked['steps']['create_cluster']['receiptId']
    assert blocked['status'] == 'blocked'
    setup_dispatch[1].runtime = runtime
    controller.reconciler = EvidenceProvider(controller, 'not_started')
    resumed = controller.reconcile(run, ALICE)
    assert resumed['status'] == 'pending'
    result = controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)
    assert result['steps']['create_cluster']['receiptId'] == old_receipt
    assert result['steps']['create_cluster']['status'] == 'verified'
    assert len(result['steps']['create_cluster']['attempts']) == 2
    assert len(setup_dispatch[7]) == 1


@pytest.mark.parametrize('outcome', ['not_started', 'incomplete'])
def test_consumed_or_partially_applied_steps_cannot_be_retried(recoverable, setup_dispatch, outcome):
    recoverable.reconciler.outcome = outcome
    with pytest.raises(recovery.RecoveryError):
        recoverable.reconcile(setup_dispatch[3], ALICE)
    state = recoverable.get(setup_dispatch[3], ALICE)
    assert state['status'] == 'uncertain' and state['targetFenceQuarantined'] is True
    assert len(setup_dispatch[7]) == 1
    with pytest.raises(controllers.ControllerError):
        recoverable.advance(setup_dispatch[3], ALICE)


@pytest.mark.parametrize('changed', ['challenge', 'run', 'plan', 'scope', 'generation', 'snapshot', 'attempt', 'resources'])
def test_mismatched_proof_scope_never_resumes_or_releases(recoverable, setup_dispatch, changed):
    mutations = {
        'challenge': {'id': 'other-challenge'}, 'run': {'run_id': 'other-run'},
        'plan': {'plan_id': 'other-plan'}, 'scope': {'scope_sha256': 'bad'},
        'generation': {'fence_generation': 999}, 'snapshot': {'snapshot_sha256': 'bad'},
        'attempt': {'attempt_id': 'other-attempt'}, 'resources': {'resources': ()},
    }
    recoverable.reconciler.transform = lambda proof: replace(proof, request=replace(proof.request, **mutations[changed]))
    with pytest.raises(recovery.RecoveryError):
        recoverable.reconcile(setup_dispatch[3], ALICE, action='release')
    state = recoverable.get(setup_dispatch[3], ALICE)
    assert not state.get('targetFenceReleased')


@pytest.mark.parametrize('field', ['workers_stopped', 'subprocesses_stopped', 'remote_operations_stopped',
                                    'scope_verified', 'state_known', 'inputs_verified'])
def test_missing_quiescence_or_runtime_inputs_cannot_resume(recoverable, setup_dispatch, field):
    recoverable.reconciler.transform = lambda proof: replace(proof, **{field: False})
    with pytest.raises(recovery.RecoveryError):
        recoverable.reconcile(setup_dispatch[3], ALICE)
    assert recoverable.get(setup_dispatch[3], ALICE)['targetFenceQuarantined'] is True


@pytest.mark.parametrize('failure', ['missing', 'digest', 'duplicate', 'unsafe_reference', 'future', 'stale', 'lease'])
def test_invalid_readback_freshness_and_exclusion_fail_closed(recoverable, setup_dispatch, failure):
    def alter(proof):
        if failure == 'missing':
            return replace(proof, verified_steps=())
        if failure == 'digest':
            return replace(proof, verified_steps=(replace(proof.verified_steps[0], input_sha256='bad'), *proof.verified_steps[1:]))
        if failure == 'duplicate':
            return replace(proof, verified_steps=(proof.verified_steps[0], proof.verified_steps[0]))
        if failure == 'unsafe_reference':
            return replace(proof, evidence_id='private/password=NEVER-ECHO')
        if failure == 'future':
            return replace(proof, observed_at='2999-01-01T00:00:00Z')
        if failure == 'stale':
            setup_dispatch[8]['now'] += timedelta(minutes=6)
        return proof
    recoverable.reconciler.transform = alter
    if failure == 'lease':
        recoverable.reconciler.check_callback = lambda: False
    with pytest.raises(recovery.RecoveryError) as error:
        recoverable.reconcile(setup_dispatch[3], ALICE)
    assert 'NEVER-ECHO' not in str(error.value)
    assert 'NEVER-ECHO' not in json.dumps(recoverable.get(setup_dispatch[3], ALICE))


@pytest.mark.parametrize('gate', ['expired', 'revoked', 'operator', 'other_owner'])
def test_resume_retains_b04_and_owner_gates(recoverable, setup_dispatch, gate):
    service, _, aid, run, *_ = setup_dispatch
    actor = ALICE
    if gate == 'expired':
        setup_dispatch[8]['now'] += timedelta(days=1)
    elif gate == 'revoked':
        service.revoke(aid, BOB)
    elif gate == 'operator':
        actor = {'username': 'alice', 'role': 'operator'}
    else:
        actor = BOB
    with pytest.raises((approvals.ApprovalError, controllers.ControllerError)):
        recoverable.reconcile(run, actor)
    assert not recoverable.reconciler.requests


@pytest.mark.parametrize('expired', [False, True])
def test_safe_retirement_releases_quarantine_without_authorizing_execution(recoverable, setup_dispatch, expired):
    service, _, aid, run, *_ = setup_dispatch
    if expired:
        setup_dispatch[8]['now'] += timedelta(days=1)
    else:
        service.revoke(aid, BOB)
    recoverable.reconciler.outcome = 'incomplete'
    recoverable.reconciler.transform = lambda proof: replace(proof, inputs_verified=False)
    result = recoverable.reconcile(run, ALICE, action='release')
    assert result['status'] == 'retired' and result['stopRequested'] is True
    assert result['targetFenceReleased'] is True
    assert not recoverable.storage.read_json(recoverable.path)['targetLocks']
    assert len(setup_dispatch[7]) == 1
    with pytest.raises((approvals.ApprovalError, controllers.ControllerError)):
        recoverable.advance(run, ALICE)
    with pytest.raises(recovery.RecoveryError):
        recoverable.reconcile(run, ALICE, action='release')
    other = another_run(recoverable, setup_dispatch)
    next_run = recoverable.advance(other, ALICE)
    assert next_run['targetFence']['generation'] > result['targetFence']['generation']


def test_unsafe_release_keeps_every_resource(recoverable, setup_dispatch):
    recoverable.reconciler.transform = lambda proof: replace(proof, safe_to_release=False)
    before = recoverable.storage.read_json(recoverable.path)['targetLocks']
    with pytest.raises(recovery.RecoveryError):
        recoverable.reconcile(setup_dispatch[3], ALICE, action='release')
    assert recoverable.storage.read_json(recoverable.path)['targetLocks'] == before


def test_missing_provider_never_asserts_recovery(recoverable, setup_dispatch):
    recoverable.reconciler = None
    before = recoverable.path.read_bytes()
    with pytest.raises(recovery.RecoveryError, match='not installed'):
        recoverable.reconcile(setup_dispatch[3], ALICE)
    assert recoverable.path.read_bytes() == before


def test_generic_blocked_retry_cannot_bypass_a_recovery_quarantine(controller, setup_dispatch):
    run = setup_dispatch[3]
    controller.verifier = None
    assert controller.advance(run, ALICE)['status'] == 'blocked'
    controller.reconciler = EvidenceProvider(controller, 'not_started')
    controller.reconciler.transform = lambda proof: replace(proof, workers_stopped=False)
    with pytest.raises(recovery.RecoveryError):
        controller.reconcile(run, ALICE)
    before = controller.path.read_bytes()
    with pytest.raises(locks.FenceError):
        controller.retry_blocked(run, ALICE)
    assert controller.path.read_bytes() == before
    controller.reconciler.transform = lambda proof: proof
    assert controller.reconcile(run, ALICE)['status'] == 'pending'


def test_revocation_during_inspection_blocks_resume(recoverable, setup_dispatch):
    recoverable.reconciler.check_callback = lambda: setup_dispatch[0].revoke(setup_dispatch[2], BOB)
    with pytest.raises(recovery.RecoveryError):
        recoverable.reconcile(setup_dispatch[3], ALICE)
    assert recoverable.get(setup_dispatch[3], ALICE)['status'] == 'uncertain'


def test_stop_during_probe_cancels_resume_even_when_stop_was_already_set(recoverable, setup_dispatch):
    run = setup_dispatch[3]
    recoverable.stop(run, ALICE)
    entered, release = threading.Event(), threading.Event()

    def inspect(*args):
        entered.set()
        assert release.wait(10)
    recoverable.reconciler.enter_callback = inspect
    with ThreadPoolExecutor(max_workers=1) as pool:
        probe = pool.submit(recoverable.reconcile, run, ALICE)
        assert entered.wait(10)
        recoverable.stop(run, ALICE)
        release.set()
        with pytest.raises(recovery.RecoveryError):
            probe.result(timeout=10)
    assert recoverable.get(run, ALICE)['stopRequested'] is True


def test_concurrent_probes_are_cas_fenced_and_only_newest_can_release(recoverable, setup_dispatch):
    run = setup_dispatch[3]
    entered, release = threading.Event(), threading.Event()
    old_provider = recoverable.reconciler

    def inspect(*args):
        entered.set()
        assert release.wait(10)
    old_provider.enter_callback = inspect
    with ThreadPoolExecutor(max_workers=1) as pool:
        old_probe = pool.submit(recoverable.reconcile, run, ALICE, action='release')
        assert entered.wait(10)
        recoverable.reconciler = EvidenceProvider(recoverable)
        result = recoverable.reconcile(run, ALICE, action='release')
        release.set()
        with pytest.raises(recovery.RecoveryError):
            old_probe.result(timeout=10)
    assert result['status'] == 'retired'
    assert recoverable.get(run, ALICE)['reconciliations'][0]['status'] == 'superseded'


def test_restart_during_inspection_keeps_targets_and_can_start_a_new_readonly_challenge(recoverable, setup_dispatch, tmp_path):
    class ProcessDied(BaseException):
        pass
    recoverable.reconciler.enter_callback = lambda *a: (_ for _ in ()).throw(ProcessDied())
    with pytest.raises(ProcessDied):
        recoverable.reconcile(setup_dispatch[3], ALICE)
    reloaded = controllers.DeploymentController(FileStorage(tmp_path), tmp_path, setup_dispatch[0],
                                               clock=lambda: setup_dispatch[8]['now'])
    assert reloaded.get(setup_dispatch[3], ALICE)['reconciliations'][-1]['status'] == 'inspecting'
    reloaded.reconciler = EvidenceProvider(reloaded)
    assert reloaded.reconcile(setup_dispatch[3], ALICE)['status'] == 'pending'


def test_final_write_failure_keeps_quarantine_and_spent_receipt(recoverable, setup_dispatch, monkeypatch):
    atomic = recoverable.storage.atomic_update_json

    def fail_commit(path, default, update):
        def guarded(document):
            result = update(document)
            history = document['runs'][setup_dispatch[3]].get('reconciliations', [])
            if history and history[-1]['status'] == 'applied':
                raise StorageError('simulated recovery commit failure')
            return result
        return atomic(path, default, guarded)
    monkeypatch.setattr(recoverable.storage, 'atomic_update_json', fail_commit)
    with pytest.raises(recovery.RecoveryError):
        recoverable.reconcile(setup_dispatch[3], ALICE, action='release')
    state = recoverable.get(setup_dispatch[3], ALICE)
    assert not state.get('targetFenceReleased') and state['targetFenceQuarantined'] is True
    assert 'dispatch' in setup_dispatch[0].get(setup_dispatch[2], ALICE)['stepClaims']['create_cluster']


def test_provider_close_failure_reports_committed_state_without_retrying(recoverable, setup_dispatch):
    recoverable.reconciler.close_error = True
    with pytest.raises(recovery.RecoveryError, match='committed'):
        recoverable.reconcile(setup_dispatch[3], ALICE, action='release')
    state = recoverable.get(setup_dispatch[3], ALICE)
    assert state['status'] == 'retired' and state['targetFenceReleased'] is True


def test_replayed_proof_and_reused_evidence_reference_cannot_apply_again(recoverable, setup_dispatch):
    run = setup_dispatch[3]
    captured = []
    recoverable.reconciler.transform = lambda proof: captured.append(proof) or proof
    recoverable.reconcile(run, ALICE)
    recoverable.stop(run, ALICE)
    recoverable.reconciler.transform = lambda proof: captured[0]
    with pytest.raises(recovery.RecoveryError):
        recoverable.reconcile(run, ALICE)
    recoverable.reconciler.transform = lambda proof: replace(proof, evidence_id=captured[0].evidence_id)
    with pytest.raises(recovery.RecoveryError):
        recoverable.reconcile(run, ALICE)
    assert recoverable.get(run, ALICE)['targetFenceQuarantined'] is True


def test_evidence_that_expires_during_inspection_cannot_commit(recoverable, setup_dispatch):
    checks = []
    def check():
        checks.append(True)
        if len(checks) == 2:
            setup_dispatch[8]['now'] += timedelta(minutes=6)
    recoverable.reconciler.check_callback = check
    with pytest.raises(recovery.RecoveryError):
        recoverable.reconcile(setup_dispatch[3], ALICE, action='release')
    assert not recoverable.get(setup_dispatch[3], ALICE).get('targetFenceReleased')


@pytest.mark.parametrize('field', ['workers_stopped', 'subprocesses_stopped', 'remote_operations_stopped',
                                    'scope_verified', 'state_known'])
def test_release_requires_complete_quiescence_proof_too(recoverable, setup_dispatch, field):
    recoverable.reconciler.transform = lambda proof: replace(proof, **{field: 1})
    with pytest.raises(recovery.RecoveryError):
        recoverable.reconcile(setup_dispatch[3], ALICE, action='release')
    assert not recoverable.get(setup_dispatch[3], ALICE).get('targetFenceReleased')


def test_changed_plan_cannot_use_recovery_lineage_binding(recoverable, setup_dispatch):
    from deployment_intent import build_graph
    intent = deepcopy(setup_dispatch[4])
    intent['credentials']['pe']['version'] = 'revision-2'
    with pytest.raises(approvals.ApprovalError):
        setup_dispatch[0].check_run_binding(setup_dispatch[2], intent, build_graph(intent), setup_dispatch[3], ALICE)


def test_corrupt_recovery_history_fails_closed(recoverable, setup_dispatch):
    recoverable.reconcile(setup_dispatch[3], ALICE)
    def corrupt(document):
        document['runs'][setup_dispatch[3]]['reconciliations'][-1]['request']['scope_sha256'] = 'bad'
    recoverable.storage.atomic_update_json(recoverable.path, {}, corrupt)
    before = recoverable.path.read_bytes()
    with pytest.raises(StorageError):
        recoverable.get(setup_dispatch[3], ALICE)
    assert recoverable.path.read_bytes() == before


def test_uninstalled_credential_step_requires_typed_readback_even_with_a_reconciliation_provider(controller, setup_dispatch):
    run = setup_dispatch[3]
    controller.advance(run, ALICE)
    controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)
    controller.advance(run, ALICE)
    assert controller.advance(run, ALICE)['status'] == 'blocked'  # No lifecycle handler installed.
    controller.reconciler = EvidenceProvider(controller)
    with pytest.raises(recovery.RecoveryError):
        controller.reconcile(run, ALICE)
    assert len(controller.reconciler.requests) == 1
    assert controller.get(run, ALICE)['targetFenceQuarantined']


def test_v11_journal_upgrades_without_resetting_ownership(recoverable, setup_dispatch, tmp_path):
    def old_version(document):
        document['contractVersion'] = '1.1'
    recoverable.storage.atomic_update_json(recoverable.path, {}, old_version)
    before = recoverable.storage.read_json(recoverable.path)
    reloaded = controllers.DeploymentController(FileStorage(tmp_path), tmp_path, setup_dispatch[0])
    reloaded.get(setup_dispatch[3], ALICE)
    after = recoverable.storage.read_json(recoverable.path)
    assert after['contractVersion'] == '1.2'
    assert after['targetLocks'] == before['targetLocks']
    assert after['fenceSequence'] == before['fenceSequence']


def test_metadata_api_does_not_accept_recovery_evidence_or_offer_an_unlock_route(client, auth_headers):
    import server
    assert not any(rule.rule.startswith('/api/deployment-runs') and
                   rule.rule.endswith('/release-locks')
                   for rule in server.app.url_map.iter_rules())
    response = client.post('/api/deployment-runs', headers=auth_headers,
        json={'approvalId': 'fixture', 'runId': 'fixture', 'intent': {}, 'graph': {},
              'workers_stopped': True, 'evidence': 'NEVER-ECHO'})
    assert response.status_code == 400 and 'NEVER-ECHO' not in response.get_data(as_text=True)


@pytest.mark.parametrize('corruption', ['missing', 'id', 'digest', 'run', 'actor'])
def test_missing_or_changed_step_reservations_cannot_be_repaired_by_resume(recoverable, setup_dispatch, corruption):
    def corrupt(document):
        claims = document['requests'][setup_dispatch[2]]['stepClaims']
        if corruption == 'missing':
            claims.pop('create_cluster')
        else:
            key = {'id': 'id', 'digest': 'inputSha256', 'run': 'runId', 'actor': 'claimedBy'}[corruption]
            claims['create_cluster'][key] = 'changed'
    setup_dispatch[0].storage.atomic_update_json(setup_dispatch[0].path, {}, corrupt)
    with pytest.raises(recovery.RecoveryError):
        recoverable.reconcile(setup_dispatch[3], ALICE)
    assert recoverable.get(setup_dispatch[3], ALICE)['targetFenceQuarantined'] is True


def test_reconcile_api_uses_trusted_provider_and_never_accepts_client_proofs(recoverable, setup_dispatch,
                                                                           client, auth_headers, monkeypatch):
    import server
    from tests.test_api import _create_user, _login
    _create_user(client, auth_headers, 'alice', 'admin')
    owner = _login(client, 'alice')
    root = '/api/deployment-runs/'+setup_dispatch[3]
    # No live provider exists by default. Failure leaves lock and state intact.
    assert client.post(root+'/reconcile', headers=owner, json={'action': 'resume'}).status_code == 503
    assert client.post(root+'/reconcile', headers=auth_headers, json={'action': 'release'}).status_code == 403
    assert client.post(root+'/reconcile', json={'action': 'release'}).status_code == 401
    _create_user(client, auth_headers, 'operator-one', 'operator')
    operator = _login(client, 'operator-one')
    assert client.post(root+'/reconcile', headers=operator, json={'action': 'release'}).status_code == 403
    invalid = client.post(root+'/reconcile', headers=owner,
        json={'action': 'release', 'workers_stopped': True, 'evidence': 'NEVER-ECHO'})
    assert invalid.status_code == 400 and 'NEVER-ECHO' not in invalid.get_data(as_text=True)
    assert client.post(root+'/reconcile', headers=owner, json={'action': []}).status_code == 400
    # Trusted test double only, supplied from application code rather than JSON.
    provider = recoverable.reconciler
    provider.transform = lambda proof: replace(proof, observed_at=proof.request.started_at)
    monkeypatch.setattr(server, '_deployment_reconciliation_provider', lambda: provider)
    monkeypatch.setattr(server._job_manager, 'submit', lambda *a, **k: pytest.fail('unexpected job'))
    released = client.post(root+'/reconcile', headers=owner, json={'action': 'release'})
    assert released.status_code == 200
    assert released.get_json()['status'] == 'retired' and released.get_json()['executionEnabled'] is False
    assert client.get(root, headers=owner).get_json()['targetFenceReleased'] is True
    assert client.post(root+'/reconcile', headers=owner, json={'action': 'release'}).status_code == 409


@pytest.mark.skipif(not os.environ.get('ZTF_TEST_DATABASE_URL'), reason='ZTF_TEST_DATABASE_URL not set')
def test_live_postgres_recovery_resume_and_release_race(intent, tmp_path):
    import deployment_intent as plans
    storage = PostgresStorage(os.environ['ZTF_TEST_DATABASE_URL'])
    service = approvals.DeploymentApprovalService(storage, tmp_path)
    service.path = Path('pytest-recovery-approvals-'+str(uuid.uuid4())+'.json')
    controller = controllers.DeploymentController(storage, tmp_path, service, verifier=Verifier())
    controller.path = Path('pytest-recovery-runs-'+str(uuid.uuid4())+'.json')
    try:
        graph = plans.build_graph(intent)
        approval = service.request(intent, graph, ALICE)
        service.decide(approval['id'], 'approved', BOB)
        run = service.launch_claim(approval['id'], intent, graph, approvals.CONFIRMATION, ALICE)['run']['id']
        controller.create(approval['id'], run, intent, graph, ALICE)
        class ProcessDied(BaseException):
            pass
        controller.verifier.verify = lambda *a: (_ for _ in ()).throw(ProcessDied())
        with pytest.raises(ProcessDied):
            controller.advance(run, ALICE)
        controller.reconciler = EvidenceProvider(controller, 'not_started')
        assert controller.reconcile(run, ALICE)['status'] == 'pending'
        controller.stop(run, ALICE)

        def release(_):
            worker = controllers.DeploymentController(storage, tmp_path, service)
            worker.path = controller.path
            worker.reconciler = EvidenceProvider(worker)
            try:
                return worker.reconcile(run, ALICE, action='release')['status'] == 'retired'
            except recovery.RecoveryError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sum(pool.map(release, range(2))) == 1
        document = storage.read_json(controller.path)
        assert document['runs'][run]['status'] == 'retired'
        assert not document['targetLocks']
    finally:
        with storage._connect() as conn:
            conn.execute('delete from ztf_documents where name in (%s, %s)',
                         (service.path.name, controller.path.name))
