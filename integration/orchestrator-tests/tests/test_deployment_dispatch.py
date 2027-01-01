"""B05 dispatch contract tests. Providers/handlers are test doubles, no lab I/O."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
from io import BytesIO

import pytest

import deployment_approvals as approvals
import deployment_dispatch as dispatch
import deployment_intent as plans
from deployment_locks import ExecutionFence, resources_for
from storage_backend import FileStorage
from tests.test_deployment_intent import intent
from tests.deployment_credential_fixtures import artifact_for
from tests.deployment_core_fixtures import artifact_for as core_artifact
from tests.deployment_network_fixtures import artifact_for as network_artifact
from tests.deployment_monitoring_fixtures import artifact_for as monitoring_artifact
from tests.deployment_network_fixtures import proof_for as network_proof
import deployment_network as network
from tests.deployment_core_fixtures import proof_for as core_proof
import deployment_core as core
from tests.deployment_credential_fixtures import proof_for
import deployment_credentials as credentials
from tests.deployment_security_fixtures import artifact_for as security_artifact, identity_artifact
from tests.deployment_monitoring_fixtures import proof_for as monitoring_proof
import deployment_monitoring as monitoring
from tests.deployment_certificate_fixtures import artifact_for as certificate_artifact, proof_for as certificate_proof, PUBLIC_CA
from tests.deployment_hardware_fixtures import artifact_for as hardware_artifact, proof_for as hardware_proof
from tests.deployment_registration_fixtures import artifact_for as registration_artifact, proof_for as registration_proof
import deployment_hardware as hardware
import deployment_registration as registration
import deployment_lifecycle as lifecycle
from tests.deployment_workload_fixtures import artifact_for as workload_artifact, proof_for as workload_proof
from tests.deployment_lifecycle_fixtures import proof_for as readiness_proof
from tests.deployment_lifecycle_fixtures import artifact_for as lifecycle_artifact, compatibility_for
from tests.deployment_security_fixtures import proof_for as security_proof
import deployment_security as security
import deployment_certificates as certificates

ALICE = {'username': 'alice', 'role': 'admin'}
BOB = {'username': 'bob', 'role': 'admin'}


class Runtime:
    def __init__(self, intent):
        self.configs = {b['id']: b'{}\n' for b in intent['configuration_bindings']}
        self.configs['credential_lifecycle'] = artifact_for(intent)
        self.configs['core'] = core_artifact(intent)
        self.configs['network'] = network_artifact(intent)
        self.configs['monitoring'] = monitoring_artifact(intent)
        self.configs['security'] = security_artifact(intent)
        self.configs['identity'] = identity_artifact(intent)
        self.configs['certificates'] = certificate_artifact(intent)
        self.configs['hardware'] = hardware_artifact(intent)
        self.configs['registration'] = registration_artifact(intent)
        self.configs['lifecycle'] = lifecycle_artifact(intent)
        self.configs['workload'] = workload_artifact(intent)
        self.compatibility = lifecycle.CompatibilityBundle('lifecycle-matrix-fixture', 'revision-1', compatibility_for(intent))
        self.hardware_trust = certificates.TrustBundle('hardware-ca-fixture', 'revision-1', PUBLIC_CA)
        self.trust = certificates.TrustBundle('certificate-ca-fixture', 'revision-1', PUBLIC_CA)
        self.images = {k: (k + '-fixture').encode() for k in intent['images']}
        self.revisions = {r['name']: r['version'] for r in list(intent['credentials'].values()) +
                          [n['bmc_credential'] for n in intent['targets']['cluster']['nodes']]}
        import json
        self.revisions.update({a['desired']['name']: a['desired']['version']
                               for a in json.loads(artifact_for(intent))['accounts'].values()})
        self.revisions.update({r['name']: r['version'] for r in json.loads(identity_artifact(intent))['probe_credentials'].values()})
        self.verified = True
        from threading import local
        self._lease_state = local()
        self.context_check = lambda: None

    @property
    def active(self):
        return getattr(self._lease_state, 'depth', 0) > 0

    @contextmanager
    def lease(self, approval_id, run_id):
        self._lease_state.depth = getattr(self._lease_state, 'depth', 0)+1
        try:
            yield self
        finally:
            self._lease_state.depth -= 1

    def configuration(self, key):
        return self.configs[key]

    def bind_fence(self, fence):
        fence.check()

    @contextmanager
    def image(self, key):
        yield BytesIO(self.images[key])

    def credential_revision(self, name):
        return self.revisions[name]

    def bind_credential_revisions(self, refs):
        return None

    def bind_identity_credentials(self, refs):
        assert self.active
        return None

    def verify_pc_registration(self, intent, graph, run_id, dependencies, challenge_id):
        assert self.active
        return registration_proof(intent, graph, run_id, dependencies[0]['observedAt'], registered=False, challenge_id=challenge_id)

    def lifecycle_compatibility(self, name, revision):
        assert self.active
        return self.compatibility

    def certificate_trust(self, name, revision):
        assert self.active
        return self.hardware_trust if name == 'hardware-ca-fixture' else self.trust

    def verify_network_attachment(self, config, cluster_uuid):
        return None

    def verified_dependency(self, step_id, digest):
        return self.verified

    def verify_context(self, intent, step, configs):
        self.context_check()


@pytest.fixture
def setup_dispatch(tmp_path, intent):
    for binding in intent['configuration_bindings']:
        artifacts = {'credential_lifecycle': artifact_for(intent), 'core': core_artifact(intent), 'network': network_artifact(intent), 'monitoring': monitoring_artifact(intent), 'security': security_artifact(intent), 'identity': identity_artifact(intent), 'certificates': certificate_artifact(intent), 'hardware': hardware_artifact(intent), 'registration': registration_artifact(intent), 'lifecycle': lifecycle_artifact(intent), 'workload': workload_artifact(intent)}
        data = artifacts.get(binding['id'], b'{}\n')
        binding['sha256'] = hashlib.sha256(data).hexdigest()
    clock = {'now': datetime.now(timezone.utc)}
    service = approvals.DeploymentApprovalService(FileStorage(tmp_path), tmp_path, lambda: clock['now'])
    graph = plans.build_graph(intent)
    record = service.request(intent, graph, ALICE)
    service.decide(record['id'], 'approved', BOB)
    run = service.launch_claim(record['id'], intent, graph, approvals.CONFIRMATION, ALICE)['run']['id']
    runtime = Runtime(intent)
    calls = []

    def handler(command):
        assert runtime.active
        calls.append(command)
        return 'handler-returned'

    dispatcher = dispatch.DeploymentDispatcher(service, runtime, handler, handler, identity_security=handler)
    return service, dispatcher, record['id'], run, intent, graph, runtime, calls, clock


def reserve(bundle, step_id='create_cluster'):
    service, _, aid, run, intent, graph, *_ = bundle
    for step in graph['steps']:
        receipt = service.step_claim(aid, intent, graph, run, step['id'], step['input_sha256'], ALICE)
        if step['id'] == step_id:
            return receipt['id']


def invoke(bundle, receipt, step_id='create_cluster', **overrides):
    service, dispatcher, aid, run, intent, graph, *_ = bundle
    arguments = dict(approval_id=aid, run_id=run, step_id=step_id, receipt_id=receipt,
                     intent=intent, graph=graph, actor=ALICE, confirmation=approvals.CONFIRMATION,
                     fence=ExecutionFence(run, graph['plan_id'], 1, tuple(resources_for(intent, graph)),
                                          lambda: None, lambda: None))
    if step_id in {'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'}:
        arguments.setdefault('cluster_uuid', '11111111-1111-1111-1111-111111111111')
        arguments.setdefault('credential_evidence', credentials.validate_evidence(
            proof_for(intent, graph, run, approvals._iso(bundle[8]['now'])), intent, graph, run, arguments['cluster_uuid']))
    if step_id in {'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'}:
        arguments.setdefault('core_evidence', core.validate_evidence(
            core_proof(intent, graph, run, approvals._iso(bundle[8]['now'])), intent, graph, run,
            arguments['cluster_uuid'], arguments['credential_evidence']))
    if step_id in {'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'}:
        arguments.setdefault('network_evidence', network.validate_evidence(
            network_proof(intent, graph, run, approvals._iso(bundle[8]['now'])), intent, graph, run,
            arguments['cluster_uuid'], arguments['credential_evidence'], arguments['core_evidence']))
    if step_id in {'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'}:
        arguments.setdefault('monitoring_evidence', monitoring.validate_evidence(
            monitoring_proof(intent, graph, run, approvals._iso(bundle[8]['now'])), intent, graph, run,
            arguments['cluster_uuid'], arguments['credential_evidence'], arguments['core_evidence'], arguments['network_evidence']))
    if step_id in {'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'}:
        arguments.setdefault('security_evidence', security.validate_evidence(
            security_proof(intent, graph, run, approvals._iso(bundle[8]['now'])), intent, graph, run,
            arguments['cluster_uuid'], arguments['credential_evidence'], arguments['core_evidence'], arguments['network_evidence'], arguments['monitoring_evidence']))
    if step_id in {'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'}:
        arguments['certificate_evidence'] = certificates.validate_evidence(
            certificate_proof(intent, graph, run, approvals._iso(bundle[8]['now'])), intent, graph, run,
            arguments['cluster_uuid'], arguments['credential_evidence'], arguments['core_evidence'], arguments['network_evidence'],
            arguments['monitoring_evidence'], arguments['security_evidence'])
    if step_id in {'pc_registration', 'lifecycle_readiness', 'workload_standards'}:
        arguments['hardware_evidence'] = hardware.validate_evidence(hardware_proof(intent, graph, run, approvals._iso(bundle[8]['now'])),
            intent, graph, run, arguments['cluster_uuid'], arguments['credential_evidence'], arguments['core_evidence'],
            arguments['network_evidence'], arguments['monitoring_evidence'], arguments['security_evidence'], arguments['certificate_evidence'])
    if step_id in {'lifecycle_readiness', 'workload_standards'}:
        arguments['registration_evidence'] = registration.validate_evidence(
            registration_proof(intent, graph, run, approvals._iso(bundle[8]['now'])), intent, graph, run, arguments['cluster_uuid'],
            arguments['credential_evidence'], arguments['core_evidence'], arguments['network_evidence'], arguments['monitoring_evidence'],
            arguments['security_evidence'], arguments['certificate_evidence'], arguments['hardware_evidence'])
    if step_id == 'workload_standards':
        arguments['lifecycle_evidence'] = lifecycle.validate_evidence(readiness_proof(intent, graph, run, approvals._iso(bundle[8]['now'])),
            intent, graph, run, arguments['cluster_uuid'], *(arguments[key] for key in ('credential_evidence', 'core_evidence',
            'network_evidence', 'monitoring_evidence', 'security_evidence', 'certificate_evidence', 'hardware_evidence', 'registration_evidence')))
    arguments.update(overrides)
    return dispatcher.dispatch(**arguments)


@pytest.mark.parametrize('step_id', ['create_cluster', *dispatch.POST_BINDINGS])
def test_exact_typed_handler_and_bytes_are_dispatched_inside_lease(setup_dispatch, step_id):
    receipt = reserve(setup_dispatch, step_id)
    assert invoke(setup_dispatch, receipt, step_id) == 'handler-returned'
    command = setup_dispatch[7][0]
    expected = {'core_baseline': core_artifact(setup_dispatch[4]), 'network_baseline': network_artifact(setup_dispatch[4]), 'monitoring': monitoring_artifact(setup_dispatch[4]), 'identity_security': security_artifact(setup_dispatch[4]), 'certificates': certificate_artifact(setup_dispatch[4]), 'hardware_oob': hardware_artifact(setup_dispatch[4]), 'pc_registration': registration_artifact(setup_dispatch[4])}
    assert command.configuration == expected.get(step_id, b'{}\n')
    assert command.step_id == step_id
    assert type(command) is (dispatch.FoundationVMCommand if step_id == 'create_cluster' else
                            dispatch.IdentitySecurityCommand if step_id == 'identity_security' else dispatch.PostDeploymentCommand)
    if step_id == 'identity_security':
        assert command.identity_configuration == identity_artifact(setup_dispatch[4])
    elif step_id != 'create_cluster':
        assert command.workflow == plans.CONFIG_WORKFLOWS[dispatch.POST_BINDINGS[step_id]]
    assert setup_dispatch[5]['execution_enabled'] is False
    assert setup_dispatch[6].active is False


@pytest.mark.parametrize('failure', ['config', 'image', 'revision', 'dependency', 'context', 'runtime'])
def test_unverified_runtime_never_dispatches_or_spends_receipt(setup_dispatch, failure):
    receipt = reserve(setup_dispatch)
    service, dispatcher, aid, _, _, _, runtime, calls, _ = setup_dispatch
    if failure == 'config':
        runtime.configs['foundation'] = b'changed'
    elif failure == 'image':
        runtime.images['aos'] = b'changed'
    elif failure == 'revision':
        runtime.revisions['pe-fixture'] = 'revision-2'
    elif failure == 'dependency':
        runtime.verified = False
    elif failure == 'context':
        runtime.context_check = lambda: (_ for _ in ()).throw(ValueError('private provider details'))
    else:
        dispatcher.runtime = None
    with pytest.raises(dispatch.DispatchError) as error:
        invoke(setup_dispatch, receipt)
    assert 'private provider details' not in str(error.value)
    assert not calls
    assert 'dispatch' not in service.get(aid, ALICE)['stepClaims']['create_cluster']


@pytest.mark.parametrize('failure', ['expired', 'revoked', 'changed', 'actor', 'receipt', 'run', 'confirmation'])
def test_b04_gates_still_apply_at_dispatch(setup_dispatch, failure):
    receipt = reserve(setup_dispatch)
    service, _, aid, _, intent, _, runtime, calls, clock = setup_dispatch
    overrides = {}
    if failure == 'expired':
        clock['now'] += timedelta(days=1)
    elif failure == 'revoked':
        service.revoke(aid, BOB)
    elif failure == 'changed':
        changed = deepcopy(intent)
        changed['software']['ncc'] = '5.2.0'
        overrides.update(intent=changed, graph=plans.build_graph(changed))
    elif failure == 'actor':
        overrides['actor'] = {'username': 'alice', 'role': 'operator'}
    elif failure == 'receipt':
        overrides['receipt_id'] = 'other-receipt'
    elif failure == 'run':
        overrides['run_id'] = 'other-run'
    else:
        overrides['confirmation'] = 'DEPLOY'
    with pytest.raises((approvals.ApprovalError, dispatch.DispatchError)):
        invoke(setup_dispatch, receipt, **overrides)
    assert not calls


def test_revocation_during_runtime_checks_is_caught_before_handler(setup_dispatch):
    receipt = reserve(setup_dispatch)
    service, _, aid, _, _, _, runtime, calls, _ = setup_dispatch
    runtime.context_check = lambda: service.revoke(aid, BOB)
    with pytest.raises(approvals.ApprovalError):
        invoke(setup_dispatch, receipt)
    assert not calls


def test_uncertain_handler_failure_stays_spent_across_reload(setup_dispatch, tmp_path):
    receipt = reserve(setup_dispatch)
    dispatcher = setup_dispatch[1]
    dispatcher.foundation = lambda c: (_ for _ in ()).throw(RuntimeError('private-secret'))
    with pytest.raises(dispatch.DispatchError, match='reconcile') as error:
        invoke(setup_dispatch, receipt)
    assert 'private-secret' not in str(error.value)
    dispatcher.approvals = approvals.DeploymentApprovalService(FileStorage(tmp_path), tmp_path)
    with pytest.raises(approvals.ApprovalError, match='already been consumed'):
        invoke(setup_dispatch, receipt)


def test_concurrent_dispatch_has_only_one_handler_call(setup_dispatch):
    receipt = reserve(setup_dispatch)

    def attempt(_):
        try:
            return invoke(setup_dispatch, receipt)
        except approvals.ApprovalError:
            return 'rejected'

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, range(2)))
    assert sorted(results) == ['handler-returned', 'rejected']
    assert len(setup_dispatch[7]) == 1


@pytest.mark.parametrize('step_id', ['preflight', 'verify_formation', 'credentials',
                                     'lifecycle_readiness', 'workload_standards', 'protection_restore',
                                     'acceptance', 'handoff'])
def test_candidate_or_control_steps_have_no_legacy_handler(setup_dispatch, step_id):
    receipt = reserve(setup_dispatch, step_id)
    expected = ('No trusted lifecycle readiness handler' if step_id == 'lifecycle_readiness' else
                'No trusted workload standards handler' if step_id == 'workload_standards' else 'No executable handler')
    with pytest.raises(dispatch.DispatchError, match=expected):
        invoke(setup_dispatch, receipt, step_id)
    assert not setup_dispatch[7]


@pytest.mark.parametrize('step_id', ['create_cluster', 'core_baseline'])
def test_server_bridge_keeps_legacy_gates_and_invokes_existing_handlers(setup_dispatch, monkeypatch, step_id):
    import server
    receipt = reserve(setup_dispatch, step_id)
    service, _, _, _, _, _, runtime, _, _ = setup_dispatch
    workers = []
    monkeypatch.setattr(server._job_manager, 'get_job', lambda *a, **k: {'user': 'alice', 'status': 'running'})
    monkeypatch.setattr(server._job_manager, '_run_foundation_vm_job', lambda *a: workers.append(('foundation', a)))
    monkeypatch.setattr(server._job_manager, '_run_job', lambda *a: workers.append(('post', a)))
    monkeypatch.setattr(server, '_maintenance_active', lambda: False)
    monkeypatch.setattr(server, '_ztf_incompatible_error', lambda *a: None)
    monkeypatch.setattr(server, '_foundation_vm_submission_error', lambda *a, **k: None)
    gate_calls = []
    monkeypatch.setattr(server, '_validate_workflow_approval', lambda data, settings: (gate_calls.append(data) or None, None))
    setup_dispatch[1].foundation = server._deployment_dispatcher('job-fixture', ALICE, runtime=runtime).foundation
    setup_dispatch[1].post_deployment = setup_dispatch[1].foundation
    invoke(setup_dispatch, receipt, step_id)
    assert workers[0][0] == ('foundation' if step_id == 'create_cluster' else 'post')
    assert gate_calls[0]['configContent'] == (core_artifact(setup_dispatch[4]).decode() if step_id == 'core_baseline' else '{}\n')
    assert gate_calls[0]['approvalId'] is None  # B04 ID never impersonates legacy approval.
    assert workers[0][1][1]['workflow'] == ('cluster-create-foundation-vm' if step_id == 'create_cluster'
                                           else 'post-foundation-baseline')


@pytest.mark.parametrize('gate', ['maintenance', 'legacy_approval', 'foundation_disabled', 'job_owner'])
def test_server_bridge_gate_failure_never_calls_worker(setup_dispatch, monkeypatch, gate):
    import server
    receipt = reserve(setup_dispatch)
    runtime = setup_dispatch[6]
    workers = []
    monkeypatch.setattr(server._job_manager, 'get_job', lambda *a, **k: {
        'user': 'other' if gate == 'job_owner' else 'alice', 'status': 'running'})
    monkeypatch.setattr(server._job_manager, '_run_foundation_vm_job', lambda *a: workers.append(a))
    monkeypatch.setattr(server, '_maintenance_active', lambda: gate == 'maintenance')
    monkeypatch.setattr(server, '_validate_workflow_approval', lambda *a: (
        'required' if gate == 'legacy_approval' else None, None))
    monkeypatch.setattr(server, 'FOUNDATION_VM_MUTATION_ENABLED', False)
    setup_dispatch[1].foundation = server._deployment_dispatcher('job-fixture', ALICE, runtime=runtime).foundation
    with pytest.raises(dispatch.DispatchError):
        invoke(setup_dispatch, receipt)
    assert not workers


def test_runtime_fixture_leases_are_independent_per_thread_and_nested(setup_dispatch):
    from threading import Event
    from concurrent.futures import ThreadPoolExecutor
    runtime = setup_dispatch[6]
    entered, other_finished = Event(), Event()
    def long_lease():
        with runtime.lease('fixture-approval', 'fixture-run'):
            entered.set()
            assert other_finished.wait(10)
            assert runtime.active
            with runtime.lease('nested-fixture-approval', 'nested-fixture-run'):
                assert runtime.active
            assert runtime.active
        assert not runtime.active
    def short_lease():
        assert entered.wait(10)
        try:
            with runtime.lease('other-fixture-approval', 'other-fixture-run'):
                assert runtime.active
        finally:
            other_finished.set()
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(long_lease), pool.submit(short_lease)]
        for future in futures:
            future.result()
    assert not runtime.active
