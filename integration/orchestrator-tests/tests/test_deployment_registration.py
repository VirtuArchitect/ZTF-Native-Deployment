"""B17 synthetic preflight, two-sided acceptance and complete-only recovery."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import hashlib
import json
import ssl
import uuid
import pytest
import deployment_approvals as approvals
import deployment_controller as controllers
import deployment_credentials as credentials
import deployment_dispatch as dispatch
import deployment_formation as formation
import deployment_hardware as hardware
import deployment_registration as registration
import deployment_reconciliation as recovery
import deployment_intent as plans
from storage_backend import StorageError
from tests.test_deployment_intent import intent
from tests.test_deployment_dispatch import setup_dispatch, ALICE, BOB, invoke, reserve
from tests.test_deployment_controller import controller
from tests.test_deployment_credentials import lifecycle
from tests.test_deployment_core import baseline
from tests.test_deployment_network import network_run
from tests.test_deployment_monitoring import monitoring_run
from tests.test_deployment_security import security_run
from tests.test_deployment_certificates import certificate_run, Store as Trust
from tests.test_deployment_hardware import hardware_run, contract as hardware_contract, advance as finish_hardware, recover as hardware_recover, Secrets as HardwareSecrets
from tests.deployment_registration_fixtures import artifact_for, proof_for, state_for
from tests.deployment_credential_fixtures import proof_for as credential_proof
from tests.deployment_certificate_fixtures import PUBLIC_CA


@pytest.fixture
def contract(hardware_contract):
    hp, args, b = hardware_contract
    hs = hardware.validate_evidence(hp, *args)
    return proof_for(b[4], b[5], b[3], approvals._iso(b[8]['now'])), (*args, hs), b


class Secrets(HardwareSecrets):
    @contextmanager
    def acquire(self, name, revision):
        with super().acquire(name, revision) as lease:
            lease.credential = replace(lease.credential, username='admin')
            yield lease


class Observer:
    def __init__(self, probe):
        self.probe, self.transform = probe, lambda p: p
    def observe(self, *args, **kwargs):
        return self.transform(self.probe.observe(*args, **kwargs))


class Reader:
    def __init__(self, bundle, secrets, trust):
        self.bundle, self.secrets, self.trust = bundle, secrets, trust
        self.registered, self.calls = False, []
        self.transform, self.after = lambda s: s, lambda: None
    def read(self, intent, cluster_uuid, materials, context, policy):
        assert self.secrets.active == 2 and self.trust.active
        assert set(materials) == {'pe', 'pc'} and all(type(v) is credentials.SecretMaterial for v in materials.values())
        assert all(v.password == 'synthetic-password' for v in materials.values())
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname and not context.hostname_checks_common_name
        assert policy['adapter_contract'] == registration.ADAPTER_CONTRACT
        self.calls.append(self.registered)
        state = state_for(intent, cluster_uuid, self.registered)
        if self.registered:
            self.after()
            state = self.transform(state)
        return state


@pytest.fixture
def registration_run(hardware_run):
    c, b = hardware_run[:2]
    assert finish_hardware(hardware_run)['steps']['hardware_oob']['status'] == 'verified'
    secrets, trust = Secrets(b[6]), Trust(b[6])
    reader = Reader(b, secrets, trust)
    observer = Observer(registration.RegistrationProbe(secrets, trust, reader, b[6].configuration, lambda: b[8]['now']))
    def dependencies(run):
        record = c.get(run, ALICE)
        return tuple(record['steps'][sid]['evidence'][key] for sid, key in registration.DEPENDENCIES)
    c.verifier = registration.RegistrationVerifier(observer, c.verifier.pe_probe, dependencies, c.verifier)
    b[6].verify_pc_registration = lambda i, g, r, deps, challenge: observer.observe(i, g, r, *deps, admission=True, challenge_id=challenge)
    calls, callback = [], {'after': lambda: None}
    def execute(command):
        assert b[6].active and type(command) is dispatch.PostDeploymentCommand
        command.fence.before_mutation()
        calls.append(command)
        reader.registered = True
        callback['after']()
        return {'status': 'success'}
    b[1].post_deployment = execute
    return c, b, reader, calls, callback, hardware_run, secrets, trust, observer


def advance(f):
    return f[0].advance(f[1][3], ALICE)


def recover(f):
    inner = hardware_recover(f[5])
    f[0].reconciler = formation.FormationReconciler(f[0].verifier.pe_probe,
        registration.RegistrationReconciler(f[8], f[0].reconciler.other))
    return inner


def test_registration_workflow_smoke_checks_both_sides_and_records_typed_evidence(registration_run):
    c, b, reader, calls, *_ = registration_run
    result = advance(registration_run)
    assert result['steps']['pc_registration']['status'] == 'verified'
    assert len(calls) == 1 and calls[0].configuration == artifact_for(b[4])
    assert calls[0].workflow == 'post-foundation-baseline' and reader.calls == [False, True]
    summary = result['steps']['pc_registration']['evidence']['registration']
    proof = registration.from_summary(summary)
    assert proof.state.pc_uuid == b[4]['targets']['prism_central']['uuid']
    assert proof.state.pc_matches[0].cluster_uuid == result['formedClusterUuid']
    persisted = json.dumps(c.get(b[3], ALICE))
    assert 'synthetic-password' not in persisted and PUBLIC_CA.decode().strip() not in persisted
    assert registration_run[6].active == 0 and not registration_run[7].active


def test_matching_existing_registration_is_verified_without_duplicate_mutation(registration_run):
    registration_run[2].registered = True
    result = advance(registration_run)
    assert result['steps']['pc_registration']['status'] == 'verified' and not registration_run[3]
    assert registration_run[2].calls == [True, True]


@pytest.mark.parametrize('field,value', [('pc_uuid', '33333333-3333-3333-3333-333333333333'), ('pc_ip', '192.0.2.99'), ('pc_version', 'other'), ('endpoint_leaf_sha256', ()), ('endpoint_tls_versions', ()),
    ('pe_cluster_uuid', '33333333-3333-3333-3333-333333333333'), ('pe_pc_uuids', ()), ('pc_matches', ()),
    ('registration_task_pending', True), ('registration_task_pending', 0), ('inventory_complete', False), ('inventory_complete', 1),
    ('pe_login_verified', False), ('pc_login_verified', False), ('tls_verified', False), ('tls_verified', 1)])
def test_two_sided_complete_settled_registration_is_required(contract, field, value):
    p, args, b = contract
    with pytest.raises(ValueError):
        registration.validate_evidence(replace(p, state=replace(p.state, **{field: value})), *args, now=b[8]['now'])


@pytest.mark.parametrize('field,value', [('cluster_uuid', '33333333-3333-3333-3333-333333333333'), ('name', 'other'),
    ('virtual_ip', '192.0.2.99'), ('node_serials', ('other',)), ('host_ips', ('192.0.2.99',)), ('cvm_ips', ()),
    ('connection_state', 'DISCONNECTED'), ('inventory_synced', False), ('inventory_synced', 1)])
def test_pc_inventory_matches_exact_verified_cluster_and_nodes(contract, field, value):
    p, args, b = contract
    matches = (replace(p.state.pc_matches[0], **{field: value}),)
    with pytest.raises(ValueError):
        registration.validate_evidence(replace(p, state=replace(p.state, pc_matches=matches)), *args, now=b[8]['now'])


@pytest.mark.parametrize('field,value', [('run_id', 'other'), ('plan_id', 'other'), ('input_sha256', 'f'*64),
    ('cluster_uuid', '33333333-3333-3333-3333-333333333333'), ('active_references_sha256', 'f'*64),
    ('hardware_input_sha256', 'f'*64), ('trust_sha256', 'f'*64), ('challenge_id', 'invalid')])
def test_registration_scope_cannot_be_replaced_by_job_success(contract, field, value):
    p, args, b = contract
    with pytest.raises(ValueError):
        registration.validate_evidence(replace(p, **{field: value}), *args, now=b[8]['now'])


@pytest.mark.parametrize('mode', ['foreign_pc', 'one_sided_pe', 'one_sided_pc', 'duplicate_match', 'duplicate_pc', 'stale', 'future', 'challenge'])
def test_preflight_rejects_conflicts_partial_state_and_replay(contract, mode):
    p, args, b = contract
    if mode == 'foreign_pc':
        p = replace(p, state=replace(p.state, pe_pc_uuids=('33333333-3333-3333-3333-333333333333',)))
    elif mode == 'one_sided_pe':
        p = replace(p, state=replace(p.state, pc_matches=()))
    elif mode == 'one_sided_pc':
        p = replace(p, state=replace(p.state, pe_pc_uuids=()))
    elif mode == 'duplicate_match':
        p = replace(p, state=replace(p.state, pc_matches=p.state.pc_matches*2))
    elif mode == 'duplicate_pc':
        p = replace(p, state=replace(p.state, pe_pc_uuids=p.state.pe_pc_uuids*2))
    elif mode in {'stale', 'future'}:
        p = replace(p, observed_at=approvals._iso(b[8]['now']+timedelta(minutes=-6 if mode == 'stale' else 1)))
    with pytest.raises(ValueError):
        registration.validate_evidence(p, *args, now=b[8]['now'], admission=True,
                                      challenge_id=str(uuid.uuid4()) if mode == 'challenge' else p.challenge_id)


@pytest.mark.parametrize('registered', [False, True])
def test_preflight_accepts_only_absence_or_complete_matching_registration(contract, registered):
    p, args, b = contract
    p = replace(p, state=state_for(b[4], p.cluster_uuid, registered))
    registration.validate_evidence(p, *args, now=b[8]['now'], admission=True, challenge_id=p.challenge_id)
    if not registered:
        with pytest.raises(registration.RegistrationError):
            registration.validate_evidence(p, *args, now=b[8]['now'])


@pytest.mark.parametrize('mode', ['digest', 'revision', 'trust', 'conflict', 'challenge', 'stale', 'revoked', 'expired'])
def test_failed_admission_never_launches_or_spends_registration(registration_run, mode):
    c, b, reader, calls, *_ = registration_run
    if mode == 'digest':
        b[6].configs['registration'] += b' '
    elif mode == 'revision':
        b[6].revisions[b[6].bound[-1]['pc']['name']] = 'changed'
    elif mode == 'trust':
        b[6].trust = replace(b[6].trust, revision='changed')
    elif mode == 'conflict':
        original = reader.read
        reader.read = lambda *a: replace(original(*a), pe_pc_uuids=('33333333-3333-3333-3333-333333333333',))
    elif mode in {'challenge', 'stale'}:
        original = b[6].verify_pc_registration
        b[6].verify_pc_registration = lambda *a: replace(original(*a), **({'challenge_id': str(uuid.uuid4())} if mode == 'challenge' else
            {'observed_at': approvals._iso(b[8]['now']-timedelta(minutes=6))}))
    elif mode == 'revoked':
        b[0].revoke(b[2], BOB)
    else:
        b[8]['now'] += timedelta(days=2)
    if mode in {'revoked', 'expired'}:
        with pytest.raises(approvals.ApprovalError):
            advance(registration_run)
    else:
        assert advance(registration_run)['status'] == 'blocked'
        assert 'dispatch' not in b[0].get(b[2], ALICE)['stepClaims']['pc_registration']
    assert not calls


@pytest.mark.parametrize('mode', ['revision', 'trust', 'approval', 'fence', 'incomplete'])
def test_changes_during_handler_cannot_complete_registration(registration_run, mode):
    c, b, reader, calls, callback, *_ = registration_run
    def change():
        if mode == 'revision':
            b[6].revisions[b[6].bound[-1]['pc']['name']] = 'changed'
        elif mode == 'trust':
            b[6].trust = replace(b[6].trust, revision='changed')
        elif mode == 'approval':
            b[0].revoke(b[2], BOB)
        elif mode == 'incomplete':
            reader.transform = lambda s: replace(s, pc_matches=())
        else:
            c.mark_interrupted(b[3], c.get(b[3], ALICE)['steps']['pc_registration']['attempt']['id'], ALICE)
    callback['after'] = change
    if mode == 'fence':
        with pytest.raises((controllers.ControllerError, ValueError)):
            advance(registration_run)
    else:
        result = advance(registration_run)
        assert result['status'] == 'uncertain' and result['targetFenceQuarantined']
    assert len(calls) == 1 and c.get(b[3], ALICE)['steps']['pc_registration']['evidence'] is None


def test_registration_recovery_smoke_refreshes_all_previous_proofs_without_replay(registration_run):
    c, b, reader, calls, *_ = registration_run
    reader.transform = lambda s: replace(s, pc_matches=())
    assert advance(registration_run)['status'] == 'uncertain'
    reader.transform = lambda s: s
    recover(registration_run)
    result = c.reconcile(b[3], ALICE)
    assert result['steps']['pc_registration']['status'] == 'verified' and not result['targetFenceQuarantined']
    assert len(calls) == 1


@pytest.mark.parametrize('mode', ['partial', 'foreign_pc', 'quiescence', 'hardware_drift', 'trust', 'stale', 'expired'])
def test_recovery_requires_fresh_complete_registration_and_b16_continuity(registration_run, mode):
    c, b, reader, calls, *_ = registration_run
    reader.transform = lambda s: replace(s, pc_matches=())
    advance(registration_run)
    reader.transform = lambda s: s
    inner = recover(registration_run)
    if mode == 'partial':
        reader.registered = False
    elif mode == 'foreign_pc':
        reader.transform = lambda s: replace(s, pe_pc_uuids=('33333333-3333-3333-3333-333333333333',))
    elif mode == 'quiescence':
        inner.transform = lambda p: replace(p, remote_operations_stopped=False)
    elif mode == 'hardware_drift':
        registration_run[5][2].transform = lambda n: replace(n, health='Warning')
    elif mode == 'trust':
        b[6].trust = replace(b[6].trust, revision='changed')
    elif mode == 'stale':
        registration_run[8].transform = lambda p: replace(p, observed_at=approvals._iso(b[8]['now']-timedelta(minutes=6)))
    else:
        b[8]['now'] += timedelta(days=2)
    with pytest.raises((recovery.RecoveryError, approvals.ApprovalError)):
        c.reconcile(b[3], ALICE)
    assert c.get(b[3], ALICE)['targetFenceQuarantined'] and len(calls) == 1


@pytest.mark.parametrize('mode', ['manual', 'unreviewed', 'unregister', 'extra_operation', 'command', 'secret', 'target',
    'old_ref', 'trust', 'tls', 'leaf', 'port', 'missing_endpoint', 'extra_endpoint'])
def test_artifact_cannot_change_scope_or_enable_other_mutations(contract, mode):
    p, args, b = contract
    config = json.loads(artifact_for(b[4]))
    op = config['plan']['operations'][0]
    policy = op['values']
    if mode == 'manual':
        op['mode'] = 'manual'
    elif mode == 'unreviewed':
        op['reviewed'] = False
    elif mode == 'unregister':
        op['id'] = 'unregister_prism_central'
    elif mode == 'extra_operation':
        config['plan']['operations'].append(deepcopy(op))
    elif mode in {'command', 'secret'}:
        policy[mode] = 'forbidden'
    elif mode in {'target', 'old_ref'}:
        config['target']['prism_central_ip' if mode == 'target' else 'pc_credential'] = 'other'
    elif mode == 'trust':
        policy['trust_bundle']['version'] = 'latest'
    elif mode == 'tls':
        policy['minimum_tls'] = 'TLSv1.1'
    elif mode == 'leaf':
        policy['endpoints'][0]['leaf_sha256'] = 'f'*64
    elif mode == 'port':
        policy['endpoints'][0]['port'] = True
    elif mode == 'missing_endpoint':
        policy['endpoints'].pop()
    else:
        policy['endpoints'].append(deepcopy(policy['endpoints'][0]))
    data = plans.canonical_json(config).encode()
    intent = deepcopy(b[4])
    next(v for v in intent['configuration_bindings'] if v['id'] == 'registration')['sha256'] = hashlib.sha256(data).hexdigest()
    graph = plans.build_graph(intent)
    cs = credentials.validate_evidence(credential_proof(intent, graph, b[3], approvals._iso(b[8]['now'])), intent, graph, b[3], p.cluster_uuid)
    with pytest.raises(registration.RegistrationError):
        registration.parse_artifact(data, intent, graph, cs, args[-2], b[3], p.cluster_uuid)


@pytest.mark.parametrize('field', ['credential_evidence', 'core_evidence', 'network_evidence', 'monitoring_evidence',
                                  'security_evidence', 'certificate_evidence', 'hardware_evidence'])
def test_b17_dispatch_requires_all_typed_dependencies(setup_dispatch, field):
    b = setup_dispatch
    receipt = reserve(b, 'pc_registration')
    with pytest.raises(dispatch.DispatchError):
        invoke(b, receipt, 'pc_registration', **{field: None})
    assert not b[7] and 'dispatch' not in b[0].get(b[2], ALICE)['stepClaims']['pc_registration']


def test_registration_legacy_mapping_smoke_uses_only_RegisterToPc(setup_dispatch):
    import server
    config = json.loads(artifact_for(setup_dispatch[4]))
    steps, errors = server._build_post_foundation_script_steps('post-foundation-baseline', config)
    assert not errors and len(steps) == 1 and steps[0]['script'] == 'RegisterToPc'
    assert steps[0]['config']['pc_ip'] == setup_dispatch[4]['targets']['prism_central']['ip']
    assert steps[0]['config']['pc_credential'] == setup_dispatch[4]['credentials']['pc']['name']


def test_concurrent_registration_dispatch_and_replay_are_single_use(setup_dispatch):
    from concurrent.futures import ThreadPoolExecutor
    b = setup_dispatch
    receipt = reserve(b, 'pc_registration')
    def attempt(_):
        try:
            invoke(b, receipt, 'pc_registration')
            return 'dispatched'
        except approvals.ApprovalError:
            return 'rejected'
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(attempt, range(2))) == ['dispatched', 'rejected']
    assert len(b[7]) == 1
    with pytest.raises(approvals.ApprovalError):
        invoke(b, receipt, 'pc_registration')


def test_corrupt_registration_journal_blocks_later_steps(registration_run):
    c, b, *_ = registration_run
    advance(registration_run)
    def corrupt(doc):
        doc['runs'][b[3]]['steps']['pc_registration']['evidence']['registration']['state']['pc_uuid'] = 'other'
    c.storage.atomic_update_json(c.path, {}, corrupt)
    with pytest.raises(StorageError):
        c.advance(b[3], ALICE)


def test_historical_registration_without_typed_proof_cannot_authorize_later_steps(registration_run):
    c, b, *_ = registration_run
    advance(registration_run)
    def historical(doc):
        doc['runs'][b[3]]['steps']['pc_registration']['evidence'].pop('registration')
    c.storage.atomic_update_json(c.path, {}, historical)
    assert c.get(b[3], ALICE)['steps']['pc_registration']['status'] == 'verified'
    with pytest.raises(controllers.ControllerError, match='PC registration'):
        c.advance(b[3], ALICE)


@pytest.mark.parametrize('mode', ['secret_type', 'secret_revision', 'pe_account', 'empty_password', 'secret_race', 'trust_race', 'tls_weakened'])
def test_probe_pins_actual_material_and_rechecks_secret_trust_and_tls(contract, mode):
    p, args, b = contract
    secrets, trust = Secrets(b[6]), Trust(b[6])
    reader = Reader(b, secrets, trust)
    reader.registered = True
    original = secrets.acquire
    @contextmanager
    def changed(name, revision):
        with original(name, revision) as lease:
            if mode == 'secret_type':
                lease.credential = object()
            elif mode == 'secret_revision':
                lease.credential = replace(lease.credential, revision='changed')
            elif mode == 'pe_account':
                lease.credential = replace(lease.credential, username='other')
            elif mode == 'empty_password':
                lease.credential = replace(lease.credential, password='')
            yield lease
    secrets.acquire = changed
    read = reader.read
    def change(*values):
        result = read(*values)
        if mode == 'secret_race':
            b[6].revisions[args[4]['artifact']['accounts']['pc']['desired']['name']] = 'changed'
        elif mode == 'trust_race':
            b[6].trust = replace(b[6].trust, revision='changed')
        elif mode == 'tls_weakened':
            values[3].check_hostname = False
        return result
    reader.read = change
    probe = registration.RegistrationProbe(secrets, trust, reader, b[6].configuration, lambda: b[8]['now'])
    with pytest.raises(registration.RegistrationError, match='not proven'):
        probe.observe(b[4], b[5], b[3], *args[4:])
    assert secrets.active == 0 and not trust.active


@pytest.mark.parametrize('mode', ['revision', 'trust', 'stale', 'missing_port'])
def test_preflight_cannot_change_inputs_or_age_out_before_consumption(setup_dispatch, mode):
    b = setup_dispatch
    receipt = reserve(b, 'pc_registration')
    def change():
        if mode == 'revision':
            b[6].revisions[b[4]['credentials']['pc']['name']] = 'changed'
        elif mode == 'trust':
            b[6].trust = replace(b[6].trust, revision='changed')
        elif mode == 'stale':
            b[8]['now'] += timedelta(minutes=6)
    b[6].context_check = change
    if mode == 'missing_port':
        b[6].verify_pc_registration = None
    with pytest.raises(dispatch.DispatchError):
        invoke(b, receipt, 'pc_registration')
    assert not b[7] and 'dispatch' not in b[0].get(b[2], ALICE)['stepClaims']['pc_registration']


@pytest.mark.parametrize('mode', ['leaf', 'tls_old', 'extra_leaf', 'duplicate_tls'])
def test_observed_endpoint_identity_and_protocol_cannot_be_relaxed(contract, mode):
    p, args, b = contract
    state = p.state
    if mode == 'leaf':
        leafs = list(state.endpoint_leaf_sha256)
        leafs[0] = (leafs[0][0], 'f'*64)
        state = replace(state, endpoint_leaf_sha256=tuple(leafs))
    elif mode == 'tls_old':
        state = replace(state, endpoint_tls_versions=tuple((e[0], 'TLSv1.1') for e in state.endpoint_tls_versions))
    elif mode == 'extra_leaf':
        state = replace(state, endpoint_leaf_sha256=(*state.endpoint_leaf_sha256, ('192.0.2.99', 'f'*64)))
    else:
        state = replace(state, endpoint_tls_versions=(state.endpoint_tls_versions[0],)*2)
    with pytest.raises(registration.RegistrationError):
        registration.validate_evidence(replace(p, state=state), *args, now=b[8]['now'])


def test_probe_preserves_retained_pc_service_account(contract):
    p, args, b = contract
    secrets, trust = Secrets(b[6]), Trust(b[6])
    original = secrets.acquire
    @contextmanager
    def service_account(name, revision):
        with original(name, revision) as lease:
            if name == b[4]['credentials']['pc']['name']:
                lease.credential = replace(lease.credential, username='pc-reader@example.test')
            yield lease
    secrets.acquire = service_account
    reader = Reader(b, secrets, trust)
    reader.registered = True
    probe = registration.RegistrationProbe(secrets, trust, reader, b[6].configuration, lambda: b[8]['now'])
    result = probe.observe(b[4], b[5], b[3], *args[4:])
    assert result.state.pc_matches and secrets.active == 0 and not trust.active


def test_pc_inventory_preserves_serial_host_cvm_associations(contract):
    p, args, b = contract
    match = p.state.pc_matches[0]
    hosts = (match.host_ips[1], match.host_ips[0], match.host_ips[2])
    state = replace(p.state, pc_matches=(replace(match, host_ips=hosts),))
    with pytest.raises(registration.RegistrationError):
        registration.validate_evidence(replace(p, state=state), *args, now=b[8]['now'])
