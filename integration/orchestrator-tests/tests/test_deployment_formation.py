"""B09 synthetic PE responses; no network or cluster operations."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import io
import json
import ssl
import uuid

import pytest

import deployment_approvals as approvals
import deployment_controller as controllers
import deployment_formation as formation
import deployment_intent as plans
import deployment_reconciliation as recovery
from storage_backend import StorageError
from tests.test_deployment_intent import intent
from tests.test_deployment_dispatch import setup_dispatch, ALICE
from tests.test_deployment_controller import controller
from tests.test_deployment_reconciliation import EvidenceProvider, uncertain

CLUSTER_UUID = '11111111-1111-1111-1111-111111111111'


class Credentials:
    def __init__(self, intent):
        ref = intent['credentials']['pe']
        self.credential = formation.PECredential(ref['name'], ref['version'], 'fixture-admin', 'fixture-private')
        self.active = False
        self.check = lambda: None

    @contextmanager
    def acquire(self, name, revision):
        assert (name, revision) == (self.credential.name, 'revision-1')
        self.active = True
        try:
            yield self
        finally:
            self.active = False


class Reader:
    def __init__(self, intent, credentials):
        target = intent['targets']['cluster']
        self.cluster = dict(uuid=CLUSTER_UUID, name=target['name'],
            cluster_external_ipaddress=target['virtual_ip'], num_nodes=3, version=intent['software']['aos'])
        self.hosts = {'metadata': {'total_entities': 3}, 'entities': [dict(
            uuid=str(uuid.UUID(int=i+1)), cluster_uuid=CLUSTER_UUID, serial=n['serial'],
            hypervisor_address=n['host_ip'], service_vmexternal_ip=n['cvm_ip'], ipmi_address=n['bmc_ip'],
            host_type='HYPER_CONVERGED', hypervisor_type='kKvm',
            hypervisor_full_name='Nutanix '+intent['software']['ahv'], is_degraded=False)
            for i, n in enumerate(target['nodes'])]}
        self.credentials = credentials
        self.calls = []
        self.after = lambda: None

    def get(self, vip, path, credential):
        assert self.credentials.active and credential is self.credentials.credential
        self.calls.append((vip, path))
        result = deepcopy(self.cluster if path == 'cluster/' else self.hosts)
        self.after()
        return result


def probe_for(intent, clock=None):
    credentials = Credentials(intent)
    reader = Reader(intent, credentials)
    return formation.PrismFormationProbe(credentials, reader, clock), reader, credentials


def test_exact_membership_independent_readback_pins_credentials_and_keeps_only_digest(intent):
    graph = plans.build_graph(intent)
    probe, reader, credentials = probe_for(intent)
    reader.hosts['entities'].reverse()
    result = probe.observe(intent, graph)
    assert result.cluster_uuid == CLUSTER_UUID
    assert result.scope_sha256 == graph['target_scope_sha256']
    assert [p for _, p in reader.calls] == ['cluster/', 'hosts/?count=4&offset=0', 'cluster/']
    assert not credentials.active
    assert 'fixture-private' not in repr(credentials.credential)
    assert 'fixture-private' not in repr(result)


@pytest.mark.parametrize('field,value', [
    ('name', 'wrong'), ('uuid', 'not-a-uuid'), ('uuid', str(uuid.UUID(int=0))),
    ('cluster_external_ipaddress', '192.0.2.99'), ('num_nodes', 4), ('num_nodes', True), ('version', 'wrong')])
def test_cluster_mismatch_fails_closed(intent, field, value):
    probe, reader, _ = probe_for(intent)
    reader.cluster[field] = value
    with pytest.raises(formation.FormationError):
        probe.observe(intent, plans.build_graph(intent))


@pytest.mark.parametrize('field,value', [
    ('serial', 'unknown'), ('uuid', 'bad'), ('cluster_uuid', str(uuid.uuid4())),
    ('hypervisor_address', '192.0.2.99'), ('service_vmexternal_ip', '192.0.2.99'),
    ('ipmi_address', '192.0.2.99'), ('host_type', 'COMPUTE_ONLY'),
    ('hypervisor_type', 'kVMware'), ('hypervisor_full_name', 'Nutanix wrong'),
    ('is_degraded', True), ('is_degraded', 0), ('is_degraded', None)])
def test_node_mismatch_fails_closed(intent, field, value):
    probe, reader, _ = probe_for(intent)
    reader.hosts['entities'][0][field] = value
    with pytest.raises(formation.FormationError):
        probe.observe(intent, plans.build_graph(intent))


@pytest.mark.parametrize('mutation', ['extra', 'missing', 'duplicate', 'duplicate_uuid', 'pagination', 'absent_field'])
def test_inventory_must_be_complete_unique_and_explicit(intent, mutation):
    probe, reader, _ = probe_for(intent)
    entities = reader.hosts['entities']
    if mutation == 'extra':
        entities.append(deepcopy(entities[0]))
    elif mutation == 'missing':
        entities.pop()
    elif mutation == 'duplicate':
        entities[1] = deepcopy(entities[0])
    elif mutation == 'duplicate_uuid':
        entities[1]['uuid'] = entities[0]['uuid']
    elif mutation == 'pagination':
        reader.hosts['metadata']['total_entities'] = 4
    else:
        del entities[0]['is_degraded']
    with pytest.raises(formation.FormationError):
        probe.observe(intent, plans.build_graph(intent))


def test_cluster_changes_mid_read_and_revision_changes_are_rejected(intent):
    probe, reader, credentials = probe_for(intent)
    reader.after = lambda: reader.cluster.update(name='changed')
    with pytest.raises(formation.FormationError):
        probe.observe(intent, plans.build_graph(intent))
    probe, reader, credentials = probe_for(intent)
    credentials.credential = replace(credentials.credential, revision='revision-2')
    with pytest.raises(formation.FormationError):
        probe.observe(intent, plans.build_graph(intent))
    assert not reader.calls
    credentials.credential = replace(credentials.credential, revision='revision-1')
    reader.after = lambda: setattr(credentials, 'check', lambda: False)
    with pytest.raises(formation.FormationError):
        probe.observe(intent, plans.build_graph(intent))


class Response(io.BytesIO):
    status = 200

    def geturl(self):
        return self.url


def transport(monkeypatch, body=b'{}', status=200, redirected=False, error=None):
    calls = []

    class Opener:
        def open(self, request, timeout):
            calls.append((request, timeout))
            if error:
                raise error
            response = Response(body)
            response.url = request.full_url + ('wrong' if redirected else '')
            response.status = status
            return response

    captured = []
    monkeypatch.setattr(formation.urllib.request, 'build_opener', lambda *h: (captured.extend(h), Opener())[1])
    return formation.PrismV2Reader(), captured, calls


def test_transport_is_get_only_verified_tls_no_proxy_and_no_redirect(monkeypatch, intent):
    reader, handlers, calls = transport(monkeypatch)
    credential = Credentials(intent).credential
    assert reader.get('192.0.2.100', 'cluster/', credential) == {}
    request, timeout = calls[0]
    assert request.method == 'GET' and request.data is None and timeout == 10
    assert request.full_url.startswith('https://192.0.2.100:9440/')
    https = next(h for h in handlers if isinstance(h, formation.urllib.request.HTTPSHandler))
    assert https._context.verify_mode == ssl.CERT_REQUIRED and https._context.check_hostname
    assert next(h for h in handlers if isinstance(h, formation.urllib.request.ProxyHandler)).proxies == {}
    with pytest.raises(formation.FormationError):
        formation._NoRedirect().redirect_request(request, None, 302, '', {}, 'https://other/')
    for vip, path in [('evil/path', 'cluster/'), ('192.0.2.100', 'vms/')]:
        with pytest.raises(ValueError):
            reader.get(vip, path, credential)
    assert len(calls) == 1


@pytest.mark.parametrize('options', [
    {'body': b'{"uuid":1,"uuid":2}'}, {'body': b'NaN'}, {'body': b'[]'},
    {'body': b'x'*(formation.MAX_BODY+1)}, {'status': 401}, {'redirected': True},
    {'error': TimeoutError('private password')}, {'error': ssl.SSLError('private password')}])
def test_transport_rejects_bad_responses_and_sanitizes(monkeypatch, intent, options):
    reader, _, _ = transport(monkeypatch, **options)
    with pytest.raises(formation.FormationError, match='Independent Prism read failed') as exc:
        reader.get('192.0.2.100', 'cluster/', Credentials(intent).credential)
    assert 'private' not in str(exc.value)


def install(controller, bundle):
    probe, reader, _ = probe_for(bundle[4], lambda: bundle[8]['now'])
    controller.verifier = formation.FormationVerifier(probe, controller.verifier)
    return probe, reader


def test_controller_smoke_creation_and_formation_durably_bind_uuid(controller, setup_dispatch):
    probe, reader = install(controller, setup_dispatch)
    run = setup_dispatch[3]
    controller.advance(run, ALICE)
    created = controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)
    assert created['formedClusterUuid'] == CLUSTER_UUID
    assert created['steps']['create_cluster']['evidence']['formation']['contract'] == formation.CONTRACT
    verified = controller.advance(run, ALICE)
    assert verified['steps']['verify_formation']['status'] == 'verified'
    assert len(setup_dispatch[7]) == 1 and len(reader.calls) == 6


def test_recovery_rejects_replacement_cluster(controller, setup_dispatch):
    probe, reader = install(controller, setup_dispatch)
    run = setup_dispatch[3]
    controller.advance(run, ALICE)
    controller.advance(run, ALICE, confirmation=approvals.CONFIRMATION)
    # Next PE observation detects a replacement cluster, even with identical IP/name/nodes.
    controller.reconciler = formation.FormationReconciler(probe, EvidenceProvider(controller, 'not_started'))
    controller.stop(run, ALICE)
    reader.cluster['uuid'] = str(uuid.uuid4())
    for n in reader.hosts['entities']:
        n['cluster_uuid'] = reader.cluster['uuid']
    with pytest.raises(recovery.RecoveryError):
        controller.reconcile(run, ALICE)
    state = controller.get(run, ALICE)
    assert state['formedClusterUuid'] == CLUSTER_UUID and state['targetFenceQuarantined']


def test_handler_success_cannot_substitute_pe_evidence(controller, setup_dispatch):
    _, reader = install(controller, setup_dispatch)
    controller.advance(setup_dispatch[3], ALICE)
    reader.hosts['entities'][0]['is_degraded'] = True
    result = controller.advance(setup_dispatch[3], ALICE, confirmation=approvals.CONFIRMATION)
    assert result['status'] == 'uncertain' and result['targetFenceQuarantined']
    assert result['steps']['create_cluster']['evidence'] is None


def test_recovery_adds_fresh_pe_evidence_without_replaying_foundation(controller, setup_dispatch):
    uncertain(controller, setup_dispatch)
    probe, reader = install(controller, setup_dispatch)
    controller.reconciler = formation.FormationReconciler(probe, EvidenceProvider(controller))
    result = controller.reconcile(setup_dispatch[3], ALICE)
    assert result['formedClusterUuid'] == CLUSTER_UUID
    assert result['steps']['create_cluster']['status'] == 'verified'
    assert not result['targetFenceQuarantined'] and len(setup_dispatch[7]) == 1
    assert len(reader.calls) == 3


def test_recovery_pe_success_does_not_replace_quiescence(controller, setup_dispatch):
    uncertain(controller, setup_dispatch)
    probe, _ = install(controller, setup_dispatch)
    other = EvidenceProvider(controller)
    other.transform = lambda p: replace(p, workers_stopped=False)
    controller.reconciler = formation.FormationReconciler(probe, other)
    with pytest.raises(recovery.RecoveryError):
        controller.reconcile(setup_dispatch[3], ALICE)
    assert controller.get(setup_dispatch[3], ALICE)['targetFenceQuarantined']


@pytest.mark.parametrize('change', ['approval', 'fence'])
def test_pe_readback_cannot_bypass_approval_or_fence(controller, setup_dispatch, change):
    _, reader = install(controller, setup_dispatch)
    controller.advance(setup_dispatch[3], ALICE)

    def interrupt():
        reader.after = lambda: None
        if change == 'approval':
            setup_dispatch[8]['now'] += timedelta(days=2)
        else:
            controller.mark_interrupted(setup_dispatch[3],
                controller.get(setup_dispatch[3], ALICE)['steps']['create_cluster']['attempt']['id'], ALICE)

    reader.after = interrupt
    if change == 'fence':
        with pytest.raises((controllers.ControllerError, ValueError)):
            controller.advance(setup_dispatch[3], ALICE, confirmation=approvals.CONFIRMATION)
    else:
        result = controller.advance(setup_dispatch[3], ALICE, confirmation=approvals.CONFIRMATION)
        assert result['status'] == 'uncertain'
    assert controller.get(setup_dispatch[3], ALICE)['steps']['create_cluster']['evidence'] is None


def test_formation_identity_corruption_is_rejected_on_reload(controller, setup_dispatch):
    install(controller, setup_dispatch)
    controller.advance(setup_dispatch[3], ALICE)
    controller.advance(setup_dispatch[3], ALICE, confirmation=approvals.CONFIRMATION)
    def corrupt(document):
        document['runs'][setup_dispatch[3]]['formedClusterUuid'] = str(uuid.uuid4())
    controller.storage.atomic_update_json(controller.path, {}, corrupt)
    with pytest.raises(StorageError):
        controller.get(setup_dispatch[3], ALICE)


@pytest.mark.parametrize('mode', ['missing', 'stale', 'future', 'before_attempt', 'scope'])
def test_controller_requires_fresh_scoped_formation_payload(controller, setup_dispatch, mode):
    controller.advance(setup_dispatch[3], ALICE)
    original = controller.verifier.verify

    def verify(intent, graph, run, step):
        result = original(intent, graph, run, step)
        proof = result.formation
        if mode == 'missing':
            proof = None
        elif mode == 'scope':
            proof = replace(proof, scope_sha256='b'*64)
        else:
            delta = {'stale': timedelta(minutes=-6), 'future': timedelta(minutes=1),
                     'before_attempt': timedelta(seconds=-1)}[mode]
            proof = replace(proof, observed_at=approvals._iso(setup_dispatch[8]['now']+delta))
        return replace(result, formation=proof)

    controller.verifier.verify = verify
    result = controller.advance(setup_dispatch[3], ALICE, confirmation=approvals.CONFIRMATION)
    assert result['status'] == 'uncertain' and result['targetFenceQuarantined']
    assert 'formedClusterUuid' not in result
    assert controller.get(setup_dispatch[3], ALICE)['steps']['create_cluster']['evidence'] is None


def test_recovery_without_typed_formation_cannot_refresh_or_release_locks(controller, setup_dispatch):
    uncertain(controller, setup_dispatch)
    other = EvidenceProvider(controller)
    other.transform = lambda p: replace(p, verified_steps=tuple(replace(s, formation=None) for s in p.verified_steps))
    controller.reconciler = other
    with pytest.raises(recovery.RecoveryError):
        controller.reconcile(setup_dispatch[3], ALICE)
    assert controller.get(setup_dispatch[3], ALICE)['targetFenceQuarantined']


def test_formation_only_verifier_does_not_claim_other_controls(intent):
    probe, reader, _ = probe_for(intent)
    verifier = formation.FormationVerifier(probe, None)
    with pytest.raises(AttributeError):
        verifier.verify(intent, plans.build_graph(intent), 'run', 'acceptance')
    assert not reader.calls
