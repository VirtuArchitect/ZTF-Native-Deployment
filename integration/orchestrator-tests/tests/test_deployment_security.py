"""B14 synthetic read-only role/security tests; no directory or host writes."""
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import hashlib
import json

import pytest
import deployment_approvals as approvals
import deployment_controller as controllers
import deployment_dispatch as dispatch
import deployment_security as security
import deployment_formation as formation
import deployment_reconciliation as recovery
import deployment_intent as plans
from storage_backend import StorageError
from tests.test_deployment_intent import intent
from tests.test_deployment_dispatch import setup_dispatch, ALICE, BOB, reserve, invoke
from tests.test_deployment_controller import controller
from tests.test_deployment_credentials import lifecycle
from tests.test_deployment_core import baseline
from tests.test_deployment_network import network_run
from tests.test_deployment_monitoring import monitoring_run, advance as finish_monitoring, recover as monitoring_recover
from tests.deployment_security_fixtures import artifact_for, identity_artifact, proof_for


class Reader:
    def __init__(self, bundle):
        self.bundle, self.complete = bundle, False
        self.transform = lambda p: p
        self.after = lambda: None

    def configuration(self, key):
        return self.bundle[6].configs[key]

    def observe(self, intent, graph, run, cs, cp, ns, ms, materials):
        if not self.complete:
            raise security.SecurityError('Identity/security state incomplete')
        assert set(materials) == set(security.ROLES)
        self.after()
        return self.transform(proof_for(intent, graph, run, approvals._iso(self.bundle[8]['now'])))


class Store:
    def __init__(self, runtime):
        self.runtime, self.active = runtime, set()
        self.transform = lambda m: m

    @contextmanager
    def acquire(self, name, revision):
        self.active.add(name)
        store = self
        class Lease:
            credential = store.transform(formation.PECredential(name, revision, name, 'synthetic-probe-secret'))
            def check(self):
                assert name in store.active
                if store.runtime.revisions[name] != revision:
                    raise ValueError('private credential revision details')
        try:
            yield Lease()
        finally:
            self.active.remove(name)


@pytest.fixture
def security_run(monitoring_run):
    c, bundle = monitoring_run[:2]
    assert finish_monitoring(monitoring_run)['steps']['monitoring']['status'] == 'verified'
    pe = c.verifier.pe_probe
    reader, store = Reader(bundle), Store(bundle[6])
    observer = security.SecurityProbe(store, reader)
    def dependencies(run):
        record = c.get(run, ALICE)
        return tuple(record['steps'][sid]['evidence'][key] for sid, key in
            [('credentials', 'credentials'), ('core_baseline', 'core'), ('network_baseline', 'network'), ('monitoring', 'monitoring')])
    c.verifier = security.SecurityVerifier(observer, pe, dependencies, c.verifier)
    calls, callback = [], {'after': lambda: None}
    def execute(command):
        assert bundle[6].active and type(command) is dispatch.IdentitySecurityCommand
        command.fence.before_mutation()
        calls.append(command)
        reader.complete = True
        callback['after']()
        return {'status': 'success'}
    bundle[1].identity_security = execute
    return c, bundle, reader, calls, callback, monitoring_run, store, observer


def advance(f):
    return f[0].advance(f[1][3], ALICE)


def recover(f):
    inner = monitoring_recover(f[5])
    f[0].reconciler = formation.FormationReconciler(f[0].verifier.pe_probe,
        security.SecurityReconciler(f[7], f[0].reconciler.other))
    return inner


def test_identity_security_workflow_smoke_binds_both_artifacts_and_independent_access(security_run):
    c, bundle, _, calls, *_ = security_run
    result = advance(security_run)
    assert result['steps']['identity_security']['status'] == 'verified'
    assert len(calls) == 1 and calls[0].configuration == artifact_for(bundle[4])
    assert calls[0].identity_configuration == identity_artifact(bundle[4])
    evidence = result['steps']['identity_security']['evidence']
    assert evidence['formation']['cluster_uuid'] == evidence['security']['clusterUuid'] == result['formedClusterUuid']
    assert len(security.from_summary(evidence['security']).access_checks) == 3
    assert not security_run[6].active
    assert 'synthetic-probe-secret' not in json.dumps(c.get(bundle[3], ALICE))


@pytest.mark.parametrize('field,value', [('run_id', 'other'), ('plan_id', 'other'), ('input_sha256', 'a'*64),
    ('cluster_uuid', '33333333-3333-3333-3333-333333333333'), ('active_references_sha256', 'a'*64),
    ('monitoring_input_sha256', 'a'*64), ('identity_references_sha256', 'a'*64), ('security_state', {}), ('identity_state', {}),
    ('directory_tls_verified', False), ('management_access_verified', False), ('access_checks', ())])
def test_job_success_never_substitutes_for_exact_bound_security_evidence(security_run, field, value):
    security_run[2].transform = lambda p: replace(p, **{field: value})
    result = advance(security_run)
    assert result['status'] == 'uncertain' and result['targetFenceQuarantined']
    assert security_run[0].get(security_run[1][3], ALICE)['steps']['identity_security']['evidence'] is None


@pytest.mark.parametrize('control', security.MANUAL)
def test_every_security_control_needs_all_exact_targets(security_run, control):
    def transform(p):
        state = deepcopy(p.security_state)
        state[control].pop(next(iter(state[control])))
        return replace(p, security_state=state)
    security_run[2].transform = transform
    assert advance(security_run)['status'] == 'uncertain'


@pytest.mark.parametrize('role,field,value', [('read_only', 'admin_allowed', True), ('read_only', 'read_allowed', False),
    ('cluster_admin', 'admin_allowed', False), ('denied', 'read_allowed', True), ('denied', 'authenticated', False),
    ('denied', 'admin_allowed', True), ('read_only', 'authenticated', 1)])
def test_least_privilege_and_real_denial_require_exact_access_checks(security_run, role, field, value):
    security_run[2].transform = lambda p: replace(p, access_checks=tuple(
        replace(c, **{field: value}) if c.role == role else c for c in p.access_checks))
    assert advance(security_run)['status'] == 'uncertain'


@pytest.mark.parametrize('minutes', [-6, 1])
def test_security_evidence_must_be_fresh_after_attempt(security_run, minutes):
    security_run[2].transform = lambda p: replace(p, observed_at=approvals._iso(security_run[1][8]['now']+timedelta(minutes=minutes)))
    assert advance(security_run)['status'] == 'uncertain'


@pytest.mark.parametrize('mode', ['security_digest', 'identity_digest', 'managed_revision', 'probe_revision', 'bind', 'handler', 'revoked', 'expired'])
def test_failed_admission_does_not_launch_or_consume_b14(security_run, mode):
    c, bundle, _, calls, *_ = security_run
    if mode.endswith('_digest'):
        bundle[6].configs[mode.removesuffix('_digest')] += b' '
    elif mode == 'managed_revision':
        bundle[6].revisions[bundle[6].bound[-1]['pe']['name']] = 'changed'
    elif mode == 'probe_revision':
        bundle[6].revisions['identity-read_only'] = 'changed'
    elif mode == 'bind':
        bundle[6].bind_identity_credentials = lambda r: False
    elif mode == 'handler':
        bundle[1].identity_security = None
    elif mode == 'revoked':
        bundle[0].revoke(bundle[2], BOB)
    else:
        bundle[8]['now'] += timedelta(days=2)
    if mode in {'revoked', 'expired'}:
        with pytest.raises(approvals.ApprovalError):
            advance(security_run)
    else:
        assert advance(security_run)['status'] == 'blocked'
        assert 'dispatch' not in bundle[0].get(bundle[2], ALICE)['stepClaims']['identity_security']
    assert not calls


@pytest.mark.parametrize('mode', ['managed_revision', 'probe_revision', 'approval', 'fence'])
def test_handler_races_cannot_complete_security_or_continue(security_run, mode):
    c, bundle, _, calls, callback, *_ = security_run
    def change():
        if mode == 'managed_revision':
            bundle[6].revisions[bundle[6].bound[-1]['pe']['name']] = 'changed'
        elif mode == 'probe_revision':
            bundle[6].revisions['identity-read_only'] = 'changed'
        elif mode == 'approval':
            bundle[0].revoke(bundle[2], BOB)
        else:
            c.mark_interrupted(bundle[3], c.get(bundle[3], ALICE)['steps']['identity_security']['attempt']['id'], ALICE)
    callback['after'] = change
    if mode == 'fence':
        with pytest.raises((controllers.ControllerError, ValueError)):
            advance(security_run)
    else:
        assert advance(security_run)['status'] == 'uncertain'
    assert len(calls) == 1 and c.get(bundle[3], ALICE)['steps']['identity_security']['evidence'] is None


def test_probe_revision_change_during_readback_cannot_complete_and_is_sanitized(security_run):
    def change():
        assert len(security_run[6].active) == 3
        security_run[1][6].revisions['identity-denied'] = 'changed'
    security_run[2].after = change
    assert advance(security_run)['status'] == 'uncertain'
    assert not security_run[6].active
    assert 'private credential' not in json.dumps(security_run[0].get(security_run[1][3], ALICE))


@pytest.mark.parametrize('mode', ['wrong_revision', 'same_principal', 'empty_secret', 'control_character'])
def test_role_probes_require_actual_distinct_pinned_material(security_run, mode):
    def transform(m):
        if mode == 'wrong_revision':
            return replace(m, revision='other')
        if mode == 'same_principal':
            return replace(m, username='same-user')
        if mode == 'empty_secret':
            return replace(m, password='')
        return replace(m, username='bad\nuser')
    security_run[6].transform = transform
    assert advance(security_run)['status'] == 'uncertain'
    assert not security_run[6].active


def test_security_recovery_smoke_refreshes_b06_through_b14_without_replay(security_run):
    c, bundle, reader, calls, *_ = security_run
    reader.transform = lambda p: replace(p, management_access_verified=False)
    advance(security_run)
    reader.transform = lambda p: p
    recover(security_run)
    result = c.reconcile(bundle[3], ALICE)
    assert result['steps']['identity_security']['status'] == 'verified' and not result['targetFenceQuarantined']
    assert len(calls) == 1


@pytest.mark.parametrize('mode', ['partial', 'quiescence', 'monitoring_drift', 'probe_revision', 'stale', 'expired'])
def test_security_recovery_fails_closed_and_retains_quarantine(security_run, mode):
    c, bundle, reader, calls, _, mr, *_ = security_run
    reader.transform = lambda p: replace(p, management_access_verified=False)
    advance(security_run)
    reader.transform = lambda p: p
    inner = recover(security_run)
    if mode == 'partial':
        reader.complete = False
    elif mode == 'quiescence':
        inner.transform = lambda p: replace(p, remote_operations_stopped=False)
    elif mode == 'monitoring_drift':
        mr[2].transform = lambda p: replace(p, ncc_passed=False)
    elif mode == 'probe_revision':
        bundle[6].revisions['identity-read_only'] = 'changed'
    elif mode == 'expired':
        bundle[8]['now'] += timedelta(days=2)
    else:
        reader.transform = lambda p: replace(p, observed_at=approvals._iso(bundle[8]['now']-timedelta(minutes=6)))
    with pytest.raises((recovery.RecoveryError, approvals.ApprovalError)):
        c.reconcile(bundle[3], ALICE)
    assert c.get(bundle[3], ALICE)['targetFenceQuarantined'] and len(calls) == 1


@pytest.mark.parametrize('mode', ['apply', 'lockdown', 'ssh', 'secret', 'omit', 'target', 'old_ref', 'scma_bool',
    'identity_apply', 'pc_uuid', 'plaintext', 'port_bool', 'directory_uuid', 'unknown_identity', 'role_admin',
    'duplicate_group', 'latest', 'duplicate_probe', 'managed_probe', 'probe_secret'])
def test_frozen_artifacts_cannot_override_restrictions_or_admit_unknown_identity_writes(setup_dispatch, mode):
    b = setup_dispatch
    sc, ic = json.loads(artifact_for(b[4])), json.loads(identity_artifact(b[4]))
    ops = sc['plan']['operations']
    if mode == 'apply':
        ops[0].update(mode='apply', reviewed=True)
    elif mode in {'lockdown', 'ssh'}:
        ops[0].update(id='cluster_lockdown' if mode == 'lockdown' else 'ssh_access_controls', mode='blocked', reviewed=True)
    elif mode == 'secret':
        ops[0]['values']['password'] = 'never-store-this'
    elif mode == 'omit':
        ops.pop()
    elif mode == 'target':
        sc['target']['prism_element_ip'] = '192.0.2.99'
    elif mode == 'old_ref':
        sc['target']['pe_credential'] = b[4]['credentials']['pe']['name']
    elif mode == 'scma_bool':
        ops[3]['values']['interval_days'] = True
    elif mode == 'identity_apply':
        ic['mode'] = 'apply'
    elif mode == 'pc_uuid':
        ic['target']['prism_central_uuid'] = 'other'
    elif mode == 'plaintext':
        ic['directory']['tls_required'] = False
    elif mode == 'port_bool':
        ic['directory']['port'] = True
    elif mode == 'directory_uuid':
        ic['directory']['uuid'] = 'not-a-uuid'
    elif mode == 'unknown_identity':
        ic['saml'] = {}
    elif mode == 'role_admin':
        ic['role_mappings'][0]['role'] = 'super_admin'
    elif mode == 'duplicate_group':
        ic['role_mappings'][1]['group_uuid'] = ic['role_mappings'][0]['group_uuid']
    elif mode == 'latest':
        ic['probe_credentials']['read_only']['version'] = 'latest'
    elif mode == 'duplicate_probe':
        ic['probe_credentials']['denied'] = ic['probe_credentials']['read_only']
    elif mode == 'managed_probe':
        from tests.deployment_credential_fixtures import artifact_for as credential_artifact
        ic['probe_credentials']['denied']['name'] = json.loads(credential_artifact(b[4]))['accounts']['pe']['desired']['name']
    else:
        ic['probe_credentials']['denied']['password'] = 'never-store-this'
    sd, idata = plans.canonical_json(sc).encode(), plans.canonical_json(ic).encode()
    intent = deepcopy(b[4])
    for binding in intent['configuration_bindings']:
        if binding['id'] in {'security', 'identity'}:
            binding['sha256'] = hashlib.sha256(sd if binding['id'] == 'security' else idata).hexdigest()
    graph = plans.build_graph(intent)
    import deployment_credentials as credentials
    from tests.deployment_credential_fixtures import proof_for as credential_proof
    cs = credentials.validate_evidence(credential_proof(intent, graph, b[3], approvals._iso(b[8]['now'])),
        intent, graph, b[3], '11111111-1111-1111-1111-111111111111')
    with pytest.raises(security.SecurityError):
        security.parse_artifacts(sd, idata, intent, graph, cs, b[3], cs['clusterUuid'])


def test_legacy_mapping_smoke_keeps_security_manual_and_lockdown_ssh_blocked(setup_dispatch):
    import server
    config = json.loads(artifact_for(setup_dispatch[4]))
    steps, errors = server._build_post_foundation_script_steps('pe-security-hardening', config)
    assert not errors and len(steps) == 5
    assert all(s['mode'] == 'manual' and s['script'] == '' and s['config'] is None for s in steps)
    for op in ('cluster_lockdown', 'ssh_access_controls'):
        assert op in server.POST_FOUNDATION_BLOCKED_OPERATIONS
        config['plan']['operations'] = [{'id': op, 'mode': 'apply', 'reviewed': True, 'values': {}}]
        assert server._post_foundation_required_errors('pe-security-hardening', config)


@pytest.mark.parametrize('field', ['credential_evidence', 'core_evidence', 'network_evidence', 'monitoring_evidence'])
def test_b14_dispatch_needs_every_typed_dependency(setup_dispatch, field):
    receipt = reserve(setup_dispatch, 'identity_security')
    with pytest.raises(dispatch.DispatchError):
        invoke(setup_dispatch, receipt, 'identity_security', **{field: None})
    assert not setup_dispatch[7]
    assert 'dispatch' not in setup_dispatch[0].get(setup_dispatch[2], ALICE)['stepClaims']['identity_security']


def test_b14_dispatch_is_single_use(setup_dispatch):
    receipt = reserve(setup_dispatch, 'identity_security')
    invoke(setup_dispatch, receipt, 'identity_security')
    with pytest.raises(approvals.ApprovalError):
        invoke(setup_dispatch, receipt, 'identity_security')
    assert len(setup_dispatch[7]) == 1


def test_concurrent_b14_dispatch_has_one_winner(setup_dispatch):
    receipt = reserve(setup_dispatch, 'identity_security')
    def attempt(_):
        try:
            invoke(setup_dispatch, receipt, 'identity_security')
            return 'dispatched'
        except approvals.ApprovalError:
            return 'rejected'
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, range(2)))
    assert sorted(results) == ['dispatched', 'rejected']
    assert len(setup_dispatch[7]) == 1


def test_historical_missing_security_metadata_is_inspectable_but_blocks_later_steps(security_run):
    c, bundle, *_ = security_run
    advance(security_run)
    def historical(doc):
        doc['runs'][bundle[3]]['steps']['identity_security']['evidence'].pop('security')
    c.storage.atomic_update_json(c.path, {}, historical)
    assert c.get(bundle[3], ALICE)['steps']['identity_security']['status'] == 'verified'
    with pytest.raises(controllers.ControllerError, match='identity/security baseline evidence'):
        advance(security_run)


def test_corrupt_security_journal_blocks_later_steps(security_run):
    c, bundle, *_ = security_run
    advance(security_run)
    def corrupt(doc):
        doc['runs'][bundle[3]]['steps']['identity_security']['evidence']['security']['directoryTlsVerified'] = False
    c.storage.atomic_update_json(c.path, {}, corrupt)
    with pytest.raises(StorageError):
        c.advance(bundle[3], ALICE)
