"""B07 ownership/fence integration tests; no remote infrastructure operations."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import timedelta
import multiprocessing
import os
from pathlib import Path
import uuid

import pytest

import deployment_approvals as approvals
import deployment_controller as controllers
import deployment_dispatch as dispatch
import deployment_intent as plans
import deployment_locks as locks
from storage_backend import FileStorage, PostgresStorage, StorageError
from tests.test_deployment_controller import controller, Verifier
from tests.test_deployment_dispatch import setup_dispatch, intent, ALICE, BOB, reserve, invoke


def another_run(controller, bundle, *, disjoint=False, change=None):
    service, _, _, _, intent, *_ = bundle
    intent = deepcopy(intent)
    intent['deployment_id'] = 'fixture-other-site'
    if disjoint:
        targets = intent['targets']
        targets['foundation_vm_ip'] = '192.0.2.110'
        targets['cluster'].update(name='HCI-OTHER', virtual_ip='192.0.2.200')
        targets['prism_central'].update(ip='203.0.113.110', uuid='12345678-1234-1234-1234-123456789abd')
        for i, node in enumerate(targets['cluster']['nodes'], 1):
            node.update(serial=f'OTHER-NODE-{i}', bmc_ip=f'198.51.100.{110+i}',
                        host_ip=f'192.0.2.{120+i}', cvm_ip=f'192.0.2.{130+i}')
    if change:
        change(intent)
    graph = plans.build_graph(intent)
    request = service.request(intent, graph, ALICE)
    service.decide(request['id'], 'approved', BOB)
    run = service.launch_claim(request['id'], intent, graph, approvals.CONFIRMATION, ALICE)['run']['id']
    controller.create(request['id'], run, intent, graph, ALICE)
    return run


@pytest.mark.parametrize('overlap', ['cluster', 'serial', 'address_alias', 'cluster_ip', 'foundation', 'pc'])
def test_overlapping_approved_runs_cannot_reserve_any_targets(controller, setup_dispatch, overlap):
    original = setup_dispatch[4]['targets']
    changes = {
        'serial': lambda i: i['targets']['cluster']['nodes'][0].update(serial=original['cluster']['nodes'][0]['serial'].lower()),
        'address_alias': lambda i: i['targets']['cluster']['nodes'][0].update(bmc_ip=original['cluster']['nodes'][0]['cvm_ip']),
        'cluster_ip': lambda i: i['targets']['cluster'].update(virtual_ip=original['cluster']['virtual_ip']),
        'foundation': lambda i: i['targets'].update(foundation_vm_ip=original['foundation_vm_ip']),
        'pc': lambda i: i['targets']['prism_central'].update(uuid=original['prism_central']['uuid']),
    }
    other = another_run(controller, setup_dispatch, disjoint=overlap != 'cluster', change=changes.get(overlap))
    controller.advance(setup_dispatch[3], ALICE)
    before = controller.storage.read_json(controller.path)
    with pytest.raises(locks.FenceError, match='already reserved'):
        controller.advance(other, ALICE)
    assert controller.storage.read_json(controller.path) == before  # No partial set or consumed generation.
    assert controller.get(other, ALICE)['steps']['preflight']['attempt'] is None
    assert not setup_dispatch[7]


def test_disjoint_runs_can_advance_and_each_attempt_carries_its_fence(controller, setup_dispatch):
    other = another_run(controller, setup_dispatch, disjoint=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda rid: controller.advance(rid, ALICE), [setup_dispatch[3], other]))
    receipts = [r['targetFence'] for r in results]
    assert receipts[0]['generation'] != receipts[1]['generation']
    assert not set(receipts[0]['resources']) & set(receipts[1]['resources'])
    for record in results:
        assert record['steps']['preflight']['attempt']['targetFence'] == record['targetFence']
        assert record['steps']['preflight']['status'] == 'verified'


def test_two_threads_racing_different_runs_have_only_one_owner(controller, setup_dispatch):
    other = another_run(controller, setup_dispatch)

    def advance(run):
        try:
            return controller.advance(run, ALICE)['status']
        except locks.FenceError:
            return 'conflict'

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(advance, [setup_dispatch[3], other]))
    assert sorted(results) == ['conflict', 'pending']


def _process_advance(directory, run, queue):
    from pathlib import Path
    root = Path(directory)
    service = approvals.DeploymentApprovalService(FileStorage(root), root)
    controller = controllers.DeploymentController(FileStorage(root), root, service, verifier=Verifier())
    try:
        queue.put(controller.advance(run, ALICE)['status'])
    except locks.FenceError:
        queue.put('conflict')


def test_processes_share_durable_target_ownership(controller, setup_dispatch, tmp_path):
    other = another_run(controller, setup_dispatch)
    context = multiprocessing.get_context('spawn')
    queue = context.Queue()
    workers = [context.Process(target=_process_advance, args=(str(tmp_path), run, queue))
               for run in (setup_dispatch[3], other)]
    try:
        for worker in workers:
            worker.start()
        results = [queue.get(timeout=30) for _ in workers]
        for worker in workers:
            worker.join(timeout=10)
            assert worker.exitcode == 0
        assert sorted(results) == ['conflict', 'pending']
    finally:
        for worker in workers:
            if worker.is_alive():
                worker.terminate()
                worker.join(timeout=10)
        queue.close()


def test_restart_and_elapsed_time_do_not_steal_targets(controller, setup_dispatch, tmp_path):
    first = setup_dispatch[3]
    controller.advance(first, ALICE)
    setup_dispatch[8]['now'] += timedelta(days=2)
    other = another_run(controller, setup_dispatch)
    reloaded = controllers.DeploymentController(FileStorage(tmp_path), tmp_path, setup_dispatch[0], verifier=Verifier())
    with pytest.raises(locks.FenceError):
        reloaded.advance(other, ALICE)
    assert reloaded.get(first, ALICE)['targetFence'] == controller.get(first, ALICE)['targetFence']


def test_uncertain_dispatch_quarantines_targets_and_invalidates_captured_guard(controller, setup_dispatch):
    run = setup_dispatch[3]
    controller.advance(run, ALICE)
    captured = []

    def uncertain(command):
        captured.append(command.fence)
        command.fence.before_mutation()
        raise RuntimeError('simulated lost response')

    setup_dispatch[1].foundation = uncertain
    result = controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)
    assert result['status'] == 'uncertain'
    with pytest.raises((locks.FenceError, controllers.ControllerError)):
        captured[0].before_mutation()
    document = controller.storage.read_json(controller.path)
    assert {lock['status'] for lock in document['targetLocks'].values()} == {'quarantined'}
    assert document['fenceSequence'] > result['targetFence']['generation']
    other = another_run(controller, setup_dispatch)
    with pytest.raises(locks.FenceError):
        controller.advance(other, ALICE)


def test_stop_and_revocation_do_not_release_a_started_deployment(controller, setup_dispatch):
    service, _, aid, run, *_ = setup_dispatch
    controller.advance(run, ALICE)
    service.revoke(aid, BOB)
    controller.stop(run, ALICE)
    other = another_run(controller, setup_dispatch)
    with pytest.raises(locks.FenceError):
        controller.advance(other, ALICE)
    assert controller.get(run, ALICE)['status'] == 'stopped'


def test_lock_write_failure_rolls_back_attempt_and_prevents_verification(controller, setup_dispatch, monkeypatch):
    import storage_backend
    before = controller.storage.read_json(controller.path)
    monkeypatch.setattr(storage_backend, '_write_durable_document',
                        lambda *a: (_ for _ in ()).throw(OSError('simulated write failure')))
    with pytest.raises((StorageError, OSError)):
        controller.advance(setup_dispatch[3], ALICE)
    assert controller.storage.read_json(controller.path) == before
    assert not setup_dispatch[7]


@pytest.mark.parametrize('erase_all', [False, True])
def test_corrupt_partial_registry_is_not_reset_or_reacquired(controller, setup_dispatch, erase_all):
    controller.advance(setup_dispatch[3], ALICE)

    def corrupt(document):
        if erase_all:
            document['targetLocks'].clear()
        else:
            document['targetLocks'].pop(next(iter(document['targetLocks'])))
    controller.storage.atomic_update_json(controller.path, {}, corrupt)
    before = controller.path.read_bytes()
    with pytest.raises(StorageError):
        controller.get(setup_dispatch[3], ALICE)
    assert controller.path.read_bytes() == before


def test_only_full_verified_release_allows_a_new_monotonic_generation(controller, setup_dispatch):
    run = setup_dispatch[3]
    controller.advance(run, ALICE)
    record = controller.get(run, ALICE)
    document = controller.storage.read_json(controller.path)
    with pytest.raises(locks.FenceError):
        locks.release_verified(document, record)
    # Unit-level completed-run fixture: production calls this only from the
    # fully verified controller commit; candidate steps still block real runs.
    record['status'] = 'verified'
    for state in record['steps'].values():
        state['status'] = 'verified'
    locks.release_verified(document, record)
    assert not document['targetLocks']
    replacement = deepcopy(record)
    replacement.update(id='other-run', targetFence=None)
    receipt = locks.acquire(document, replacement)
    assert receipt['generation'] > record['targetFence']['generation']
    with pytest.raises(locks.FenceError):
        locks.assert_owned(document, record)


def test_controller_releases_only_in_full_verified_completion_commit(controller, setup_dispatch):
    service, _, aid, run, _, graph, *_ = setup_dispatch
    controller.advance(run, ALICE)
    original_generation = controller.get(run, ALICE)['targetFence']['generation']
    # Synthetic trusted historical verification fixture for candidate steps.
    # It does not implement those adapters or claim live owner acceptance.
    for step in graph['steps'][1:-1]:
        service.step_claim(aid, setup_dispatch[4], graph, run, step['id'], step['input_sha256'], ALICE)

    def seed_history(document):
        record = document['runs'][run]
        for step in graph['steps'][1:-1]:
            record['steps'][step['id']].update(status='verified', evidence={
                'runId': run, 'stepId': step['id'], 'inputSha256': step['input_sha256'],
                'evidenceId': f'fixture-history:{step["id"]}'})
        from dataclasses import asdict
        from tests.test_deployment_controller import Verifier
        for sid in ('create_cluster', 'verify_formation', 'credentials', 'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'):
            proof = Verifier().verify(setup_dispatch[4], graph, run, sid).formation
            record['steps'][sid]['evidence']['formation'] = asdict(proof)
            record['formedClusterUuid'] = proof.cluster_uuid
        from deployment_credentials import validate_evidence
        result = Verifier().verify(setup_dispatch[4], graph, run, 'credentials')
        record['steps']['credentials']['evidence']['credentials'] = validate_evidence(
            result.credentials, setup_dispatch[4], graph, run, record['formedClusterUuid'])
        from deployment_core import validate_evidence as validate_core
        result = Verifier().verify(setup_dispatch[4], graph, run, 'core_baseline')
        record['steps']['core_baseline']['evidence']['core'] = validate_core(result.core, setup_dispatch[4], graph, run,
            record['formedClusterUuid'], record['steps']['credentials']['evidence']['credentials'])
        from deployment_network import validate_evidence as validate_network
        result = Verifier().verify(setup_dispatch[4], graph, run, 'network_baseline')
        record['steps']['network_baseline']['evidence']['network'] = validate_network(result.network, setup_dispatch[4], graph, run,
            record['formedClusterUuid'], record['steps']['credentials']['evidence']['credentials'], record['steps']['core_baseline']['evidence']['core'])
        record['formedNetworkIds'] = {n.name: n.uuid for n in result.network.networks}
        from deployment_monitoring import bind as bind_monitoring
        result = Verifier().verify(setup_dispatch[4], graph, run, 'monitoring')
        record['steps']['monitoring']['evidence']['monitoring'] = bind_monitoring(record, result.monitoring, None, None)
        from deployment_security import bind as bind_security
        result = Verifier().verify(setup_dispatch[4], graph, run, 'identity_security')
        record['steps']['identity_security']['evidence']['security'] = bind_security(record, result.security, None, None)
        from deployment_certificates import bind as bind_certificates
        result = Verifier().verify(setup_dispatch[4], graph, run, 'certificates')
        record['steps']['certificates']['evidence']['certificates'] = bind_certificates(record, result.certificates, None, None)
        from deployment_hardware import bind as bind_hardware
        result = Verifier().verify(setup_dispatch[4], graph, run, 'hardware_oob')
        record['steps']['hardware_oob']['evidence']['hardware'] = bind_hardware(record, result.hardware, None, None)
        from deployment_registration import bind as bind_registration
        result = Verifier().verify(setup_dispatch[4], graph, run, 'pc_registration')
        record['steps']['pc_registration']['evidence']['registration'] = bind_registration(record, result.registration, None, None)
        from deployment_lifecycle import bind as bind_readiness
        result = Verifier().verify(setup_dispatch[4], graph, run, 'lifecycle_readiness')
        record['steps']['lifecycle_readiness']['evidence']['lifecycle'] = bind_readiness(record, result.lifecycle, None, None)
        from deployment_workload import bind as bind_workload
        result = Verifier().verify(setup_dispatch[4], graph, run, 'workload_standards')
        record['steps']['workload_standards']['evidence']['workload'] = bind_workload(record, result.workload, None, None)
    controller.storage.atomic_update_json(controller.path, {}, seed_history)
    result = controller.advance(run, ALICE)
    assert result['status'] == 'verified' and result['targetFenceReleased'] is True
    assert not controller.storage.read_json(controller.path)['targetLocks']
    other = another_run(controller, setup_dispatch)
    next_run = controller.advance(other, ALICE)
    assert next_run['targetFence']['generation'] > original_generation


def test_fence_loss_during_runtime_validation_prevents_handler_and_approval_consumption(controller, setup_dispatch):
    run = setup_dispatch[3]
    controller.advance(run, ALICE)

    def interrupt():
        record = controller.get(run, ALICE)
        controller.mark_interrupted(run, record['steps']['create_cluster']['attempt']['id'], ALICE)
    setup_dispatch[6].context_check = interrupt
    with pytest.raises((locks.FenceError, controllers.ControllerError)):
        controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)
    assert not setup_dispatch[7]
    approval = setup_dispatch[0].get(setup_dispatch[2], ALICE)
    assert 'dispatch' not in approval['stepClaims']['create_cluster']
    assert controller.get(run, ALICE)['status'] == 'uncertain'


def test_typed_dispatch_requires_fence_and_runtime_binding(setup_dispatch):
    receipt = reserve(setup_dispatch)
    with pytest.raises(dispatch.DispatchError, match='fence is required'):
        invoke(setup_dispatch, receipt, fence=None)
    setup_dispatch[6].bind_fence = None
    with pytest.raises(dispatch.DispatchError):
        invoke(setup_dispatch, receipt)
    assert not setup_dispatch[7]


def test_internal_server_guard_checks_mutations_and_cancellation_ownership():
    import server
    calls = []
    fence = locks.ExecutionFence('run', 'plan', 1, ('node:fixture',),
        lambda: calls.append('owner'), lambda: calls.append('mutation'))
    server._check_deployment_fence({'_deploymentFence': fence})
    server._check_deployment_fence({'_deploymentFence': fence}, cancellation=True)
    assert calls == ['mutation', 'owner']
    with pytest.raises(locks.FenceError):
        server._check_deployment_fence({'_deploymentFence': {'generation': 1}})
    server._check_deployment_fence({})  # Unrelated legacy paths are unchanged.


@pytest.mark.parametrize('configure_ipmi', [False, True])
def test_foundation_worker_rechecks_fence_before_each_mutating_request(monkeypatch, configure_ipmi):
    import server
    manager = server._job_manager
    completed = []
    for name in ('_emit', '_update_progress', '_set_diagnostics'):
        monkeypatch.setattr(manager, name, lambda *a, **k: None)
    monkeypatch.setattr(manager, '_complete', lambda *a: completed.append(a))
    monkeypatch.setattr(manager, 'get_job', lambda *a, **k: {'status': 'running'})
    monkeypatch.setattr(server, '_record_execution_history', lambda **k: None)
    monkeypatch.setattr(server, '_validate_foundation_vm_intent', lambda *a: [])
    monkeypatch.setattr(server, '_run_foundation_vm_preflight', lambda *a: ([], 1, 0))
    monkeypatch.setattr(server, '_build_foundation_vm_native_payload', lambda *a: {
        'blocks': [{'nodes': [{'ipmi_configure_now': configure_ipmi}]}]})
    monkeypatch.setattr(server, '_foundation_vm_request_json', lambda *a, **k: pytest.fail('unexpected remote request'))

    def stale():
        raise locks.FenceError('stale test fence')
    fence = locks.ExecutionFence('run', 'plan', 1, (), stale, stale)
    manager._run_foundation_vm_job('fixture-job', {
        'configContent': '{}\n', 'configFile': 'fixture.yml', '_deploymentFence': fence}, 'alice')
    assert completed[0][1] == 'failed'


def test_post_deployment_worker_rechecks_fence_before_subprocess(monkeypatch):
    import server
    manager = server._job_manager
    completed = []
    for name in ('_emit', '_update_progress', '_set_diagnostics'):
        monkeypatch.setattr(manager, name, lambda *a, **k: None)
    monkeypatch.setattr(manager, '_complete', lambda *a: completed.append(a))
    monkeypatch.setattr(server, '_record_execution_history', lambda **k: None)
    monkeypatch.setattr(server, '_validate_post_foundation_plan', lambda *a, **k: ([], 1, 0))
    monkeypatch.setattr(server, '_ztf_incompatible_error', lambda *a: None)
    monkeypatch.setattr(server, '_build_post_foundation_script_steps', lambda *a: ([{
        'script': 'AddNtpServersPe', 'operation': 'ntp_servers', 'config': {}}], []))
    monkeypatch.setattr(server.subprocess, 'run', lambda *a, **k: pytest.fail('unexpected subprocess'))

    def stale():
        raise locks.FenceError('stale test fence')
    fence = locks.ExecutionFence('run', 'plan', 1, (), stale, stale)
    manager._run_job('fixture-job', {'workflow': 'post-foundation-baseline',
        'configContent': '{}\n', 'configFile': 'fixture.yml', '_deploymentFence': fence}, 'alice')
    assert completed[0][1] == 'failed'


def test_conflicting_started_legacy_runs_fail_upgrade_without_rewriting(controller, setup_dispatch):
    first = setup_dispatch[3]
    other = another_run(controller, setup_dispatch)
    controller.advance(first, ALICE)

    def legacy_conflict(document):
        document['contractVersion'] = '1.0'
        document.pop('targetLocks')
        document.pop('fenceSequence')
        for record in document['runs'].values():
            record.pop('targetFence', None)
            record.pop('targetFenceQuarantined', None)
        source = deepcopy(document['runs'][first]['steps']['preflight'])
        target = document['runs'][other]['steps']['preflight']
        source['inputSha256'] = target['inputSha256']
        source['evidence'].update(runId=other, inputSha256=target['inputSha256'])
        document['runs'][other]['steps']['preflight'] = source
    controller.storage.atomic_update_json(controller.path, {}, legacy_conflict)
    before = controller.path.read_bytes()
    with pytest.raises(StorageError, match='reconciliation'):
        controller.get(first, ALICE)
    assert controller.path.read_bytes() == before


@pytest.mark.skipif(not os.environ.get('ZTF_TEST_DATABASE_URL'), reason='ZTF_TEST_DATABASE_URL not set')
def test_live_postgres_target_race_and_restart(intent, tmp_path):
    storage = PostgresStorage(os.environ['ZTF_TEST_DATABASE_URL'])
    service = approvals.DeploymentApprovalService(storage, tmp_path)
    service.path = Path('pytest-lock-approvals-'+str(uuid.uuid4())+'.json')
    controller = controllers.DeploymentController(storage, tmp_path, service, verifier=Verifier())
    controller.path = Path('pytest-lock-runs-'+str(uuid.uuid4())+'.json')
    try:
        run_ids = []
        for index in range(2):
            frozen = deepcopy(intent)
            frozen['deployment_id'] = f'fixture-pg-{index}'
            graph = plans.build_graph(frozen)
            request = service.request(frozen, graph, ALICE)
            service.decide(request['id'], 'approved', BOB)
            run = service.launch_claim(request['id'], frozen, graph, approvals.CONFIRMATION, ALICE)['run']['id']
            controller.create(request['id'], run, frozen, graph, ALICE)
            run_ids.append(run)

        def advance(run):
            try:
                controller.advance(run, ALICE)
                return True
            except locks.FenceError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sum(pool.map(advance, run_ids)) == 1
        reloaded = controllers.DeploymentController(storage, tmp_path, service)
        reloaded.path = controller.path
        owners = [reloaded.get(run, ALICE)['targetFence'] for run in run_ids]
        assert sum(owner is not None for owner in owners) == 1
    finally:
        with storage._connect() as conn:
            conn.execute('delete from ztf_documents where name in (%s, %s)',
                         (service.path.name, controller.path.name))


@pytest.mark.parametrize('active', [False, True])
def test_legacy_journal_upgrade_protects_started_work(controller, setup_dispatch, tmp_path, active):
    run = setup_dispatch[3]
    if active:
        class ProcessDied(BaseException):
            pass
        controller.verifier.verify = lambda *a: (_ for _ in ()).throw(ProcessDied())
        with pytest.raises(ProcessDied):
            controller.advance(run, ALICE)
    else:
        controller.advance(run, ALICE)

    def legacy(document):
        document['contractVersion'] = '1.0'
        document.pop('targetLocks')
        document.pop('fenceSequence')
        for record in document['runs'].values():
            record.pop('targetFence', None)
            for state in record['steps'].values():
                for attempt in state['attempts']:
                    attempt.pop('targetFence', None)
                if state['attempt']:
                    state['attempt'].pop('targetFence', None)
    controller.storage.atomic_update_json(controller.path, {}, legacy)
    reloaded = controllers.DeploymentController(FileStorage(tmp_path), tmp_path, setup_dispatch[0])
    result = reloaded.get(run, ALICE)
    assert result['targetFence']
    document = controller.storage.read_json(controller.path)
    assert document['contractVersion'] == controllers.JOURNAL_VERSION
    assert {lock['status'] for lock in document['targetLocks'].values()} == ({'quarantined'} if active else {'held'})
    other = another_run(reloaded, setup_dispatch)
    with pytest.raises(locks.FenceError):
        reloaded.advance(other, ALICE)
    if active:
        attempt_id = result['steps']['preflight']['attempt']['id']
        assert reloaded.mark_interrupted(run, attempt_id, ALICE)['status'] == 'uncertain'
