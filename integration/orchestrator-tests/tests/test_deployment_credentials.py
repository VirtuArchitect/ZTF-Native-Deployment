"""B10 candidate adapters and observers; no physical targets or real secrets."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import hashlib
import json

import pytest

import deployment_approvals as approvals
import deployment_credentials as credentials
import deployment_controller as controllers
import deployment_formation as formation
import deployment_intent as plans
import deployment_reconciliation as recovery
from storage_backend import FileStorage, StorageError
from tests.test_deployment_dispatch import setup_dispatch, ALICE, BOB
from tests.test_deployment_controller import controller
from tests.test_deployment_reconciliation import EvidenceProvider
from tests.test_deployment_formation import Reader, CLUSTER_UUID
from tests.deployment_credential_fixtures import artifact_for, proof_for
from tests.test_deployment_intent import intent


class Store:
    def __init__(self, intent, adapter, runtime):
        self.intent, self.adapter, self.runtime = intent, adapter, runtime
        self.active = False

    @contextmanager
    def acquire(self, name, revision):
        ref = self.adapter.artifact['accounts']['pe']['desired'] if self.adapter.state['pe'] else self.intent['credentials']['pe']
        if (name, revision) != (ref['name'], ref['version']):
            raise ValueError('Credential is not active')
        secret = self.runtime.credential(name, revision)
        self.credential = formation.PECredential(name, revision, secret.username, secret.password)
        self.active = True
        try:
            yield self
        finally:
            self.active = False

    def check(self):
        return None


class Adapter:
    def __init__(self, intent, graph):
        self.artifact = credentials.parse_artifact(artifact_for(intent), intent, graph)
        self.state = {key: key == 'pc' for key in self.artifact['accounts']}
        self.calls = []
        self.before = lambda: None
        self.after = lambda key: None
        self.preflight_result = None
        self.consumers = False
        self.consumer_failure = False

    @contextmanager
    def lease(self, command, material):
        self.command, self.material = command, material
        self.active = True
        try:
            yield self
        finally:
            self.active = False

    def bind_fence(self, fence):
        self.fence = fence

    def preflight(self):
        assert self.active and self.command.cluster_uuid == CLUSTER_UUID
        assert len(self.material) == 14
        self.before()
        return self.preflight_result

    def check(self):
        assert self.active
        self.fence.check()

    def rotate(self, account):
        self.fence.before_mutation()
        self.calls.append(account)
        self.state[account] = True
        self.after(account)

    def verify_login(self, account):
        return self.state[account]

    def synchronize_consumers(self):
        self.fence.before_mutation()
        if self.consumer_failure:
            raise RuntimeError('private consumer error')
        self.consumers = True

    def verify_consumers(self):
        return self.consumers


class Observer:
    def __init__(self, bundle, adapter):
        self.bundle, self.adapter = bundle, adapter
        self.transform = lambda p: p

    def observe(self, intent, graph, run):
        if not all(self.adapter.state.values()) or not self.adapter.consumers:
            raise credentials.CredentialError('Independent login and consumer evidence is incomplete')
        return self.transform(proof_for(intent, graph, run, approvals._iso(self.bundle[8]['now'])))


@pytest.fixture
def lifecycle(controller, setup_dispatch):
    bundle = setup_dispatch
    runtime = bundle[6]
    artifact = credentials.parse_artifact(artifact_for(bundle[4]), bundle[4], bundle[5])
    material = {}
    for key, account in artifact['accounts'].items():
        for phase in ('current', 'desired'):
            ref = account[phase]
            runtime.revisions[ref['name']] = ref['version']
            material[ref['name']] = credentials.SecretMaterial(ref['name'], ref['version'],
                {'cluster': 'nutanix', 'hypervisor': 'root', 'pe': 'admin'}.get(key, 'fixture-admin'),
                f'private-{key}-{ref["version"]}')
    runtime.credential = lambda name, revision: material[name]
    runtime.bound = []
    runtime.bind_credential_revisions = lambda refs: runtime.bound.append(refs)
    adapter = Adapter(bundle[4], bundle[5])
    bundle[1].credential_lifecycle = credentials.CredentialLifecycleHandler(adapter)
    store = Store(bundle[4], adapter, runtime)
    probe = formation.PrismFormationProbe(store, Reader(bundle[4], store), lambda: bundle[8]['now'])
    observer = Observer(bundle, adapter)
    controller.verifier = credentials.CredentialVerifier(observer, probe, controller.verifier)
    for _ in range(3):
        controller.advance(bundle[3], ALICE, confirmation=approvals.CONFIRMATION)
    return controller, bundle, adapter, observer, probe, material


def advance(lifecycle, confirmation=credentials.CONFIRMATION):
    controller, bundle, *_ = lifecycle
    return controller.advance(bundle[3], ALICE, confirmation=confirmation)


def test_lifecycle_smoke_rotates_once_binds_verified_revisions_and_dispatches_next_step(lifecycle):
    controller, bundle, adapter, _, _, _ = lifecycle
    result = advance(lifecycle)
    assert result['steps']['credentials']['status'] == 'verified'
    assert result['formedClusterUuid'] == CLUSTER_UUID
    assert len(adapter.calls) == 6 and 'pc' not in adapter.calls
    assert result['steps']['credentials']['evidence']['credentials']['verifiedAccounts'] == sorted(adapter.state)
    assert 'private-' not in json.dumps(result)
    assert not adapter.active
    next_step = controller.advance(bundle[3], ALICE)
    assert next_step['steps']['core_baseline']['status'] == 'verified'
    assert bundle[6].bound[-1]['pe'] == adapter.artifact['accounts']['pe']['desired']
    assert bundle[4]['credentials']['pe'] == adapter.artifact['accounts']['pe']['current']


@pytest.mark.parametrize('mode', ['confirmation', 'digest', 'revision', 'provider', 'preflight'])
def test_admission_blocks_without_rotation_and_preserves_dispatch_authority(lifecycle, mode):
    controller, bundle, adapter, *_ = lifecycle
    if mode == 'digest':
        bundle[6].configs['credential_lifecycle'] += b' '
    elif mode == 'revision':
        ref = adapter.artifact['accounts']['pe']['desired']
        bundle[6].revisions[ref['name']] = 'wrong'
    elif mode == 'provider':
        bundle[1].credential_lifecycle = None
    elif mode == 'preflight':
        adapter.preflight_result = True
    result = advance(lifecycle, '' if mode == 'confirmation' else credentials.CONFIRMATION)
    assert not adapter.calls
    # Failure after dispatch consumption remains uncertain even before a write.
    assert result['status'] == ('uncertain' if mode == 'preflight' else 'blocked')
    assert controller.get(bundle[3], ALICE)['steps']['credentials']['evidence'] is None


@pytest.mark.parametrize('mode', ['partial', 'consumers', 'observer', 'expired', 'revoked', 'revision'])
def test_uncertain_rotation_never_replays_or_activates_partial_credentials(lifecycle, mode):
    controller, bundle, adapter, observer, *_ = lifecycle
    if mode == 'consumers':
        adapter.consumer_failure = True
    elif mode == 'observer':
        observer.transform = lambda p: replace(p, checks=p.checks[:-1])
    else:
        def fail(key):
            adapter.after = lambda key: None
            if mode == 'partial':
                raise RuntimeError('private secret transport exception')
            if mode == 'expired':
                bundle[8]['now'] += timedelta(days=2)
            elif mode == 'revoked':
                bundle[0].revoke(bundle[2], BOB)
            else:
                ref = adapter.artifact['accounts']['pe']['desired']
                bundle[6].revisions[ref['name']] = 'changed'
        adapter.after = fail
    result = advance(lifecycle)
    assert result['status'] == 'uncertain' and result['targetFenceQuarantined']
    assert result['steps']['credentials']['evidence'] is None
    assert 'private-' not in json.dumps(controller.get(bundle[3], ALICE))
    calls = list(adapter.calls)
    with pytest.raises((controllers.ControllerError, approvals.ApprovalError)):
        controller.advance(bundle[3], ALICE, confirmation=credentials.CONFIRMATION)
    with pytest.raises((controllers.ControllerError, approvals.ApprovalError)):
        controller.retry_blocked(bundle[3], ALICE)
    assert adapter.calls == calls


def reconciler(lifecycle):
    controller, bundle, _, observer, probe, _ = lifecycle
    inner = EvidenceProvider(controller)
    controller.reconciler = formation.FormationReconciler(probe, credentials.CredentialReconciler(observer, inner))
    return inner


def test_recovery_smoke_completed_rotation_uses_new_pe_revision_without_replay(lifecycle):
    controller, bundle, adapter, observer, probe, _ = lifecycle
    observer.transform = lambda p: replace(p, checks=())
    assert advance(lifecycle)['status'] == 'uncertain'
    calls = list(adapter.calls)
    observer.transform = lambda p: p
    reconciler(lifecycle)
    result = controller.reconcile(bundle[3], ALICE)
    assert result['steps']['credentials']['status'] == 'verified' and result['status'] == 'pending'
    assert adapter.calls == calls and not result['targetFenceQuarantined']
    assert controller.advance(bundle[3], ALICE)['steps']['core_baseline']['status'] == 'verified'


def test_partial_recovery_blocks_even_with_quiescence_and_cannot_unspend_dispatch(lifecycle):
    controller, bundle, adapter, *_ = lifecycle
    adapter.after = lambda key: (_ for _ in ()).throw(RuntimeError())
    assert advance(lifecycle)['status'] == 'uncertain'
    reconciler(lifecycle)
    with pytest.raises(recovery.RecoveryError):
        controller.reconcile(bundle[3], ALICE)
    assert controller.get(bundle[3], ALICE)['targetFenceQuarantined']
    assert len(adapter.calls) == 1


@pytest.mark.parametrize('mode', ['stale', 'run', 'cluster', 'policy', 'consumers', 'metadata', 'login'])
def test_independent_credential_evidence_is_complete_fresh_and_bound(lifecycle, mode):
    controller, bundle, adapter, observer, *_ = lifecycle
    def transform(proof):
        if mode == 'stale':
            return replace(proof, observed_at=approvals._iso(bundle[8]['now']-timedelta(minutes=6)))
        if mode == 'run':
            return replace(proof, run_id='other-run')
        if mode == 'cluster':
            return replace(proof, cluster_uuid='22222222-2222-2222-2222-222222222222')
        return replace(proof, checks=(replace(proof.checks[0], **{mode+'_verified': False}),)+proof.checks[1:])
    observer.transform = transform
    assert advance(lifecycle)['status'] == 'uncertain'
    assert controller.get(bundle[3], ALICE)['steps']['credentials']['evidence'] is None


def test_stale_fence_during_rotation_prevents_remaining_mutations(lifecycle):
    controller, bundle, adapter, *_ = lifecycle
    def interrupt(key):
        adapter.after = lambda key: None
        controller.mark_interrupted(bundle[3], controller.get(bundle[3], ALICE)['steps']['credentials']['attempt']['id'], ALICE)
    adapter.after = interrupt
    with pytest.raises((controllers.ControllerError, ValueError)):
        advance(lifecycle)
    assert len(adapter.calls) == 1 and controller.get(bundle[3], ALICE)['targetFenceQuarantined']


@pytest.mark.parametrize('mode', ['missing', 'secret', 'pc_rotate', 'alias', 'same', 'pins', 'external', 'duplicate'])
def test_artifact_is_closed_reference_only_complete_and_digest_bound(intent, mode):
    artifact = json.loads(artifact_for(intent))
    if mode == 'missing':
        del artifact['accounts']['pe']
    elif mode == 'secret':
        artifact['accounts']['pe']['password'] = 'secret'
    elif mode == 'pc_rotate':
        artifact['accounts']['pc']['mode'] = 'rotate'
    elif mode == 'alias':
        artifact['accounts']['pe']['desired']['version'] = 'current'
    elif mode == 'same':
        artifact['accounts']['pe']['desired'] = artifact['accounts']['pe']['current']
    elif mode == 'pins':
        artifact['accounts']['cluster']['ssh_host_keys'] = {}
    elif mode == 'external':
        artifact['external_consumers'] = 'unapproved'
    data = plans.canonical_json(artifact).encode()
    if mode == 'duplicate':
        data = data.replace(b'{', b'{"contract":"duplicate",', 1)
    next(b for b in intent['configuration_bindings'] if b['id'] == 'credential_lifecycle')['sha256'] = hashlib.sha256(data).hexdigest()
    with pytest.raises(credentials.CredentialError):
        credentials.parse_artifact(data, intent, plans.build_graph(intent))


def test_journal_corruption_and_changed_active_revision_block_downstream(lifecycle):
    controller, bundle, adapter, *_ = lifecycle
    advance(lifecycle)
    ref = adapter.artifact['accounts']['pe']['desired']
    bundle[6].revisions[ref['name']] = 'changed'
    assert controller.advance(bundle[3], ALICE)['status'] == 'blocked'
    def corrupt(document):
        proof = document['runs'][bundle[3]]['steps']['credentials']['evidence']['credentials']
        proof['artifact']['accounts']['pe']['desired']['version'] = 'tampered'
    controller.storage.atomic_update_json(controller.path, {}, corrupt)
    with pytest.raises(StorageError):
        controller.get(bundle[3], ALICE)


@pytest.mark.parametrize('mode', ['username', 'secret_revision', 'password_same', 'controls'])
def test_actual_material_must_match_account_policy_and_pinned_revision(lifecycle, mode):
    _, _, adapter, _, _, material = lifecycle
    account = adapter.artifact['accounts']['cluster']
    name = account['desired']['name']
    if mode == 'username':
        material[name] = replace(material[name], username='admin')
    elif mode == 'secret_revision':
        material[name] = replace(material[name], revision='different')
    elif mode == 'password_same':
        material[name] = replace(material[name], password=material[account['current']['name']].password)
    else:
        material[name] = replace(material[name], password='hidden\ncontrol')
    result = advance(lifecycle)
    assert result['status'] == 'uncertain' and not adapter.calls
    assert 'private-' not in repr(material[name])


def test_recovery_pe_success_cannot_override_b08_exclusion_failure(lifecycle):
    controller, bundle, _, observer, *_ = lifecycle
    observer.transform = lambda p: replace(p, checks=())
    advance(lifecycle)
    observer.transform = lambda p: p
    inner = reconciler(lifecycle)
    inner.transform = lambda p: replace(p, workers_stopped=False)
    with pytest.raises(recovery.RecoveryError):
        controller.reconcile(bundle[3], ALICE)
    assert controller.get(bundle[3], ALICE)['targetFenceQuarantined']


def test_retirement_of_partial_rotation_still_requires_original_b08_release_proof(lifecycle):
    controller, bundle, adapter, *_ = lifecycle
    adapter.after = lambda key: (_ for _ in ()).throw(RuntimeError())
    advance(lifecycle)
    inner = reconciler(lifecycle)
    inner.transform = lambda p: replace(p, safe_to_release=False)
    with pytest.raises(recovery.RecoveryError):
        controller.reconcile(bundle[3], ALICE, action='release')
    inner.transform = lambda p: p
    result = controller.reconcile(bundle[3], ALICE, action='release')
    assert result['status'] == 'retired' and result['targetFenceReleased']
    assert len(adapter.calls) == 1
