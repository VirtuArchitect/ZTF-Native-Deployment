"""B18 synthetic lifecycle readiness; no live inventory jobs or upgrades."""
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
import deployment_dispatch as dispatch
import deployment_formation as formation
import deployment_lifecycle as readiness
import deployment_registration as registration
import deployment_reconciliation as recovery
import deployment_intent as plans
from storage_backend import StorageError
from tests.test_deployment_intent import intent
from tests.test_deployment_dispatch import setup_dispatch, ALICE, BOB, reserve, invoke
from tests.test_deployment_controller import controller
from tests.test_deployment_credentials import lifecycle
from tests.test_deployment_core import baseline
from tests.test_deployment_network import network_run
from tests.test_deployment_monitoring import monitoring_run
from tests.test_deployment_security import security_run
from tests.test_deployment_certificates import certificate_run, Store as Trust
from tests.test_deployment_hardware import hardware_run, contract as hardware_contract
from tests.test_deployment_registration import registration_run, contract as registration_contract, advance as finish_registration, recover as registration_recover, Secrets, Observer
from tests.deployment_lifecycle_fixtures import artifact_for, compatibility_for, proof_for, state_for
from tests.deployment_certificate_fixtures import PUBLIC_CA
from tests.deployment_credential_fixtures import proof_for as credential_proof
import deployment_credentials as credentials


@pytest.fixture
def contract(registration_contract):
    rp, args, b = registration_contract
    rs = registration.validate_evidence(rp, *args)
    return proof_for(b[4], b[5], b[3], approvals._iso(b[8]['now'])), (*args, rs), b


class CompatibilityStore:
    def __init__(self, runtime):
        self.runtime, self.active = runtime, False
    @contextmanager
    def acquire(self, name, revision):
        store = self
        class Lease:
            material = store.runtime.compatibility
            def check(self):
                assert store.active
                if store.runtime.compatibility != self.material or self.material.name != name or self.material.revision != revision:
                    raise ValueError('private compatibility-store error')
        self.active = True
        try:
            yield Lease()
        finally:
            self.active = False


class Reader:
    def __init__(self, bundle, secrets, trust, compatibility):
        self.bundle, self.secrets, self.trust, self.compatibility = bundle, secrets, trust, compatibility
        self.complete, self.calls = False, []
        self.transform, self.after = lambda s: s, lambda: None
    def read(self, intent, cluster_uuid, materials, context, policy):
        assert self.secrets.active == 2 and self.trust.active and self.compatibility.active
        assert set(materials) == {'pe', 'pc'} and all(type(v) is credentials.SecretMaterial for v in materials.values())
        assert all(v.password == 'synthetic-password' for v in materials.values())
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname and not context.hostname_checks_common_name
        assert policy['adapter_contract'] == readiness.ADAPTER_CONTRACT
        if not self.complete:
            raise readiness.LifecycleError('Readiness evidence incomplete')
        self.calls.append(cluster_uuid)
        self.after()
        return self.transform(state_for(intent, cluster_uuid, approvals._iso(self.bundle[8]['now'])))


@pytest.fixture
def readiness_run(registration_run):
    c, b = registration_run[:2]
    assert finish_registration(registration_run)['steps']['pc_registration']['status'] == 'verified'
    secrets, trust, compatibility = Secrets(b[6]), Trust(b[6]), CompatibilityStore(b[6])
    reader = Reader(b, secrets, trust, compatibility)
    observer = Observer(readiness.LifecycleProbe(secrets, trust, compatibility, reader, b[6].configuration, lambda: b[8]['now']))
    def dependencies(run):
        record = c.get(run, ALICE)
        return tuple(record['steps'][sid]['evidence'][key] for sid, key in readiness.DEPENDENCIES)
    c.verifier = readiness.LifecycleVerifier(observer, c.verifier.pe_probe, dependencies, c.verifier)
    calls, callback = [], {'after': lambda: None}
    def execute(command):
        assert b[6].active and type(command) is dispatch.LifecycleReadinessCommand
        command.fence.before_mutation()
        calls.append(command)
        reader.complete = True
        callback['after']()
        return {'status': 'success'}
    b[1].lifecycle_readiness = execute
    return c, b, reader, calls, callback, registration_run, secrets, trust, compatibility, observer


def advance(f):
    return f[0].advance(f[1][3], ALICE)


def recover(f):
    inner = registration_recover(f[5])
    f[0].reconciler = formation.FormationReconciler(f[0].verifier.pe_probe,
        readiness.LifecycleReconciler(f[9], f[0].reconciler.other))
    return inner


def test_readiness_workflow_smoke_records_fresh_three_node_compatibility_and_ncc(readiness_run):
    c, b, reader, calls, *_ = readiness_run
    result = advance(readiness_run)
    assert result['steps']['lifecycle_readiness']['status'] == 'verified'
    assert len(calls) == 1 and calls[0].configuration == artifact_for(b[4]) and len(reader.calls) == 1
    assert len(readiness_run[5][3]) == 1  # No registration replay or generic handler fallback.
    proof = readiness.from_summary(result['steps']['lifecycle_readiness']['evidence']['lifecycle'])
    assert len(proof.state.nodes) == 3 and proof.state.warning_findings == proof.state.critical_findings == 0
    assert proof.compatibility_artifact == compatibility_for(b[4])
    persisted = json.dumps(c.get(b[3], ALICE))
    assert 'synthetic-password' not in persisted and PUBLIC_CA.decode().strip() not in persisted
    assert readiness_run[6].active == 0 and not readiness_run[7].active and not readiness_run[8].active


@pytest.mark.parametrize('field,value', [('cluster_uuid', 'other'), ('pc_uuid', 'other'), ('pc_ip', '192.0.2.99'),
    ('pe_pc_uuid', 'other'), ('pc_cluster_uuid', 'other'), ('registration_connected', False), ('registration_synced', False),
    ('pe_versions', {}), ('pc_versions', {}), ('nodes', ()), ('inventory_complete', False), ('inventory_complete', 1),
    ('inventory_task_pending', True), ('update_task_pending', True), ('reboot_required', True), ('reboot_required', 0),
    ('cluster_healthy', False), ('ncc_passed', False), ('prechecks_passed', False), ('critical_findings', 1),
    ('warning_findings', 1), ('warning_findings', False), ('inventory_report_sha256', 'invalid'), ('ncc_report_sha256', ''),
    ('precheck_report_sha256', 'invalid'), ('pe_login_verified', False), ('pc_login_verified', False),
    ('endpoint_leaf_sha256', ()), ('endpoint_tls_versions', ()), ('tls_verified', False), ('tls_verified', 1)])
def test_incomplete_unhealthy_pending_or_wrong_scope_readiness_rejects(contract, field, value):
    p, args, b = contract
    with pytest.raises(ValueError):
        readiness.validate_evidence(replace(p, state=replace(p.state, **{field: value})), *args, now=b[8]['now'])


@pytest.mark.parametrize('field,value', [('serial', 'other'), ('system_uuid', '33333333-3333-3333-3333-333333333333'),
    ('host_ip', '192.0.2.99'), ('cvm_ip', '192.0.2.99'), ('aos_version', 'other'), ('ahv_version', 'other'), ('firmware', {})])
def test_inventory_preserves_b16_hardware_and_node_version_associations(contract, field, value):
    p, args, b = contract
    nodes = (replace(p.state.nodes[0], **{field: value}), *p.state.nodes[1:])
    with pytest.raises(ValueError):
        readiness.validate_evidence(replace(p, state=replace(p.state, nodes=nodes)), *args, now=b[8]['now'])


@pytest.mark.parametrize('field,value', [('run_id', 'other'), ('plan_id', 'other'), ('input_sha256', 'f'*64),
    ('cluster_uuid', 'other'), ('active_references_sha256', 'f'*64), ('registration_input_sha256', 'f'*64),
    ('trust_sha256', 'f'*64), ('compatibility_sha256', 'f'*64), ('challenge_id', 'invalid')])
def test_readiness_proof_is_bound_to_run_plan_registration_and_inputs(contract, field, value):
    p, args, b = contract
    with pytest.raises(ValueError):
        readiness.validate_evidence(replace(p, **{field: value}), *args, now=b[8]['now'])


@pytest.mark.parametrize('field', ['inventory_completed_at','ncc_completed_at','prechecks_completed_at','observed_at'])
@pytest.mark.parametrize('minutes', [-6, 1])
def test_all_readiness_reports_must_be_fresh_and_after_attempt(contract, field, minutes):
    p, args, b = contract
    at = approvals._iso(b[8]['now']+timedelta(minutes=minutes))
    p = replace(p, observed_at=at) if field == 'observed_at' else replace(p, state=replace(p.state, **{field: at}))
    with pytest.raises(ValueError):
        readiness.validate_evidence(p, *args, now=b[8]['now'], since=approvals._iso(b[8]['now']))


@pytest.mark.parametrize('mode', ['unsupported', 'unknown', 'hardware', 'software', 'builds', 'source', 'expired', 'future', 'unbounded', 'extra'])
def test_actual_compatibility_snapshot_must_match_approved_context_and_validity(contract, mode):
    p, args, b = contract
    record = json.loads(compatibility_for(b[4]))
    if mode in {'unsupported','unknown'}:
        record['support'] = mode
    elif mode in {'hardware','software','builds'}:
        record[mode] = {}
    elif mode == 'source':
        record['source']['version'] = 'latest'
    elif mode == 'expired':
        record['valid_until'] = approvals._iso(b[8]['now']-timedelta(seconds=1))
    elif mode == 'future':
        record['valid_from'] = approvals._iso(b[8]['now']+timedelta(seconds=1))
    elif mode == 'unbounded':
        record['valid_until'] = approvals._iso(b[8]['now']+timedelta(days=100))
    else:
        record['download_url'] = 'forbidden'
    data = plans.canonical_json(record).encode()
    ref = {'name': 'matrix-fixture', 'version': 'revision-1', 'sha256': hashlib.sha256(data).hexdigest()}
    with pytest.raises(readiness.LifecycleError):
        readiness.validate_compatibility(readiness.CompatibilityBundle(ref['name'], ref['version'], data), ref, b[4], b[8]['now'])


@pytest.mark.parametrize('mode', ['handler', 'digest', 'revision', 'trust', 'matrix_revision', 'matrix_bytes', 'revoked', 'expired'])
def test_failed_admission_does_not_launch_or_spend_readiness(readiness_run, mode):
    c, b, reader, calls, *_ = readiness_run
    if mode == 'handler':
        b[1].lifecycle_readiness = None
    elif mode == 'digest':
        b[6].configs['lifecycle'] += b' '
    elif mode == 'revision':
        b[6].revisions[b[6].bound[-1]['pc']['name']] = 'changed'
    elif mode == 'trust':
        b[6].trust = replace(b[6].trust, revision='changed')
    elif mode.startswith('matrix_'):
        b[6].compatibility = replace(b[6].compatibility, **({'revision': 'changed'} if mode == 'matrix_revision' else {'data': b'changed'}))
    elif mode == 'revoked':
        b[0].revoke(b[2], BOB)
    else:
        b[8]['now'] += timedelta(days=2)
    if mode in {'revoked', 'expired'}:
        with pytest.raises(approvals.ApprovalError):
            advance(readiness_run)
    else:
        assert advance(readiness_run)['status'] == 'blocked'
        assert 'dispatch' not in b[0].get(b[2], ALICE)['stepClaims']['lifecycle_readiness']
    assert not calls and not reader.calls


@pytest.mark.parametrize('mode', ['revision', 'trust', 'matrix', 'approval', 'fence', 'incomplete'])
def test_handler_success_never_overrides_revisions_approval_fence_or_independent_proof(readiness_run, mode):
    c, b, reader, calls, callback, *_ = readiness_run
    def change():
        if mode == 'revision':
            b[6].revisions[b[6].bound[-1]['pc']['name']] = 'changed'
        elif mode == 'trust':
            b[6].trust = replace(b[6].trust, revision='changed')
        elif mode == 'matrix':
            b[6].compatibility = replace(b[6].compatibility, revision='changed')
        elif mode == 'approval':
            b[0].revoke(b[2], BOB)
        elif mode == 'incomplete':
            reader.transform = lambda s: replace(s, update_task_pending=True)
        else:
            c.mark_interrupted(b[3], c.get(b[3], ALICE)['steps']['lifecycle_readiness']['attempt']['id'], ALICE)
    callback['after'] = change
    if mode == 'fence':
        with pytest.raises((controllers.ControllerError, ValueError)):
            advance(readiness_run)
    else:
        result = advance(readiness_run)
        assert result['status'] == 'uncertain' and result['targetFenceQuarantined']
    assert len(calls) == 1 and c.get(b[3], ALICE)['steps']['lifecycle_readiness']['evidence'] is None


def test_readiness_recovery_smoke_refreshes_prior_evidence_without_replay(readiness_run):
    c, b, reader, calls, *_ = readiness_run
    reader.transform = lambda s: replace(s, inventory_complete=False)
    assert advance(readiness_run)['status'] == 'uncertain'
    reader.transform = lambda s: s
    recover(readiness_run)
    result = c.reconcile(b[3], ALICE)
    assert result['steps']['lifecycle_readiness']['status'] == 'verified' and not result['targetFenceQuarantined']
    assert len(calls) == 1


@pytest.mark.parametrize('mode', ['partial', 'quiescence', 'registration_drift', 'hardware_drift', 'matrix', 'stale', 'expired', 'challenge'])
def test_recovery_requires_complete_fresh_readiness_b17_and_b16_continuity(readiness_run, mode):
    c, b, reader, calls, *_ = readiness_run
    reader.transform = lambda s: replace(s, inventory_complete=False)
    advance(readiness_run)
    reader.transform = lambda s: s
    inner = recover(readiness_run)
    if mode == 'partial':
        reader.complete = False
    elif mode == 'quiescence':
        inner.transform = lambda p: replace(p, remote_operations_stopped=False)
    elif mode == 'registration_drift':
        readiness_run[5][2].transform = lambda s: replace(s, pc_matches=())
    elif mode == 'hardware_drift':
        readiness_run[5][5][2].transform = lambda n: replace(n, health='Warning')
    elif mode == 'matrix':
        b[6].compatibility = replace(b[6].compatibility, revision='changed')
    elif mode == 'stale':
        reader.transform = lambda s: replace(s, inventory_completed_at=approvals._iso(b[8]['now']-timedelta(minutes=6)))
    elif mode == 'challenge':
        readiness_run[9].transform = lambda p: replace(p, challenge_id=str(uuid.uuid4()))
    else:
        b[8]['now'] += timedelta(days=2)
    with pytest.raises((recovery.RecoveryError, approvals.ApprovalError)):
        c.reconcile(b[3], ALICE)
    assert c.get(b[3], ALICE)['targetFenceQuarantined'] and len(calls) == 1


@pytest.mark.parametrize('mode', ['apply', 'upgrade', 'reboot', 'refresh', 'extra_operation', 'secret', 'url', 'target', 'old_ref', 'matrix_latest', 'tls', 'leaf'])
def test_readiness_artifact_cannot_enable_updates_or_relax_frozen_scope(contract, mode):
    p, args, b = contract
    config = json.loads(artifact_for(b[4]))
    op, policy = config['plan']['operations'][0], config['plan']['operations'][0]['values']
    if mode == 'apply':
        op.update(mode='apply', reviewed=True)
    elif mode in {'upgrade','reboot','refresh'}:
        op.update(id=mode, reviewed=True)
    elif mode == 'extra_operation':
        config['plan']['operations'].append(deepcopy(op))
    elif mode in {'secret','url'}:
        policy[mode] = 'forbidden'
    elif mode in {'target','old_ref'}:
        config['target']['prism_central_ip' if mode == 'target' else 'pc_credential'] = 'other'
    elif mode == 'matrix_latest':
        policy['compatibility']['version'] = 'latest'
    elif mode == 'tls':
        policy['minimum_tls'] = 'TLSv1.1'
    else:
        policy['endpoints'][0]['leaf_sha256'] = 'f'*64
    data = plans.canonical_json(config).encode()
    intent = deepcopy(b[4])
    next(v for v in intent['configuration_bindings'] if v['id'] == 'lifecycle')['sha256'] = hashlib.sha256(data).hexdigest()
    graph = plans.build_graph(intent)
    cs = credentials.validate_evidence(credential_proof(intent, graph, b[3], approvals._iso(b[8]['now'])), intent, graph, b[3], p.cluster_uuid)
    with pytest.raises(readiness.LifecycleError):
        readiness.parse_artifact(data, intent, graph, cs, args[-3], b[3], p.cluster_uuid)


@pytest.mark.parametrize('field', ['credential_evidence', 'core_evidence', 'network_evidence', 'monitoring_evidence', 'security_evidence',
                                  'certificate_evidence', 'hardware_evidence', 'registration_evidence'])
def test_dispatch_requires_all_b10_b17_typed_summaries(setup_dispatch, field):
    b = setup_dispatch
    b[1].lifecycle_readiness = lambda command: b[7].append(command)
    receipt = reserve(b, 'lifecycle_readiness')
    with pytest.raises(dispatch.DispatchError):
        invoke(b, receipt, 'lifecycle_readiness', **{field: None})
    assert not b[7] and 'dispatch' not in b[0].get(b[2], ALICE)['stepClaims']['lifecycle_readiness']


def test_dedicated_readiness_dispatch_has_no_legacy_fallback_and_is_single_use(setup_dispatch):
    from concurrent.futures import ThreadPoolExecutor
    b = setup_dispatch
    def handler(command):
        assert type(command) is dispatch.LifecycleReadinessCommand and b[6].active
        b[7].append(command)
        return 'readiness-returned'
    b[1].lifecycle_readiness = handler
    b[1].post_deployment = lambda command: pytest.fail('Generic handler must not receive lifecycle readiness')
    receipt = reserve(b, 'lifecycle_readiness')
    def attempt(_):
        try:
            invoke(b, receipt, 'lifecycle_readiness')
            return 'dispatched'
        except approvals.ApprovalError:
            return 'rejected'
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(attempt, range(2))) == ['dispatched', 'rejected']
    assert len(b[7]) == 1 and b[7][0].configuration == artifact_for(b[4])
    with pytest.raises(approvals.ApprovalError):
        invoke(b, receipt, 'lifecycle_readiness')


@pytest.mark.parametrize('mode', ['corrupt', 'historical'])
def test_stored_readiness_cannot_be_bypassed_for_later_steps(readiness_run, mode):
    c, b, *_ = readiness_run
    advance(readiness_run)
    def change(doc):
        evidence = doc['runs'][b[3]]['steps']['lifecycle_readiness']['evidence']
        if mode == 'corrupt':
            evidence['lifecycle']['state']['update_task_pending'] = True
        else:
            evidence.pop('lifecycle')
    c.storage.atomic_update_json(c.path, {}, change)
    if mode == 'corrupt':
        with pytest.raises(StorageError):
            c.advance(b[3], ALICE)
    else:
        assert c.get(b[3], ALICE)['steps']['lifecycle_readiness']['status'] == 'verified'
        with pytest.raises(controllers.ControllerError, match='lifecycle readiness'):
            c.advance(b[3], ALICE)


@pytest.mark.parametrize('mode', ['untyped_secret','secret_revision','secret_race','trust_race','matrix_race','tls_weakened'])
def test_probe_leases_actual_material_and_rechecks_revisions_and_policy(contract, mode):
    p, args, b = contract
    secrets, trust, compatibility = Secrets(b[6]), Trust(b[6]), CompatibilityStore(b[6])
    reader = Reader(b, secrets, trust, compatibility)
    reader.complete = True
    original = secrets.acquire
    @contextmanager
    def changed(name, revision):
        with original(name, revision) as lease:
            if mode == 'untyped_secret':
                lease.credential = object()
            elif mode == 'secret_revision':
                lease.credential = replace(lease.credential, revision='changed')
            yield lease
    secrets.acquire = changed
    read = reader.read
    def change(*values):
        result = read(*values)
        if mode == 'secret_race':
            b[6].revisions[b[4]['credentials']['pc']['name']] = 'changed'
        elif mode == 'trust_race':
            b[6].trust = replace(b[6].trust, revision='changed')
        elif mode == 'matrix_race':
            b[6].compatibility = replace(b[6].compatibility, revision='changed')
        elif mode == 'tls_weakened':
            values[3].check_hostname = False
        return result
    reader.read = change
    probe = readiness.LifecycleProbe(secrets, trust, compatibility, reader, b[6].configuration, lambda: b[8]['now'])
    with pytest.raises(readiness.LifecycleError, match='not proven'):
        probe.observe(b[4], b[5], b[3], *args[4:])
    assert secrets.active == 0 and not trust.active and not compatibility.active


@pytest.mark.parametrize('mode', ['matrix', 'revision', 'trust', 'expiry'])
def test_inputs_are_rechecked_after_runtime_context_before_consumption(setup_dispatch, mode):
    b = setup_dispatch
    b[1].lifecycle_readiness = lambda command: b[7].append(command)
    receipt = reserve(b, 'lifecycle_readiness')
    def change():
        if mode == 'matrix':
            b[6].compatibility = replace(b[6].compatibility, revision='changed')
        elif mode == 'revision':
            b[6].revisions[b[4]['credentials']['pc']['name']] = 'changed'
        elif mode == 'trust':
            b[6].trust = replace(b[6].trust, revision='changed')
        else:
            b[8]['now'] += timedelta(days=32)
    b[6].context_check = change
    with pytest.raises(dispatch.DispatchError):
        invoke(b, receipt, 'lifecycle_readiness')
    assert not b[7] and 'dispatch' not in b[0].get(b[2], ALICE)['stepClaims']['lifecycle_readiness']


def test_duplicate_inventory_nodes_cannot_satisfy_readiness(contract):
    p, args, b = contract
    nodes = (p.state.nodes[0], p.state.nodes[0], p.state.nodes[2])
    with pytest.raises(readiness.LifecycleError):
        readiness.validate_evidence(replace(p, state=replace(p.state, nodes=nodes)), *args, now=b[8]['now'])
