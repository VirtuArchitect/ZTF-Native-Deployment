"""B15 synthetic certificate/revocation observations; no live TLS targets."""
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import hashlib
import json
import ssl

import pytest
import deployment_approvals as approvals
import deployment_controller as controllers
import deployment_dispatch as dispatch
import deployment_certificates as certificates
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
from tests.test_deployment_monitoring import monitoring_run
from tests.test_deployment_security import security_run, advance as finish_security, recover as security_recover
from tests.deployment_certificate_fixtures import artifact_for, proof_for, endpoint_for, PUBLIC_CA


class Store:
    def __init__(self, runtime):
        self.runtime, self.active = runtime, False
    @contextmanager
    def acquire(self, name, revision):
        store = self
        class Lease:
            material = store.runtime.trust
            def check(self):
                assert store.active
                if store.runtime.trust != self.material or self.material.name != name or self.material.revision != revision:
                    raise ValueError('private trust-store error')
        self.active = True
        try:
            yield Lease()
        finally:
            self.active = False


class Reader:
    def __init__(self, bundle, store):
        self.bundle, self.store, self.complete = bundle, store, False
        self.transform = lambda p: p
        self.after = lambda: None
        self.calls = []
    def read(self, endpoint, material, policy):
        assert self.store.active and material.pem == PUBLIC_CA
        if not self.complete:
            raise certificates.CertificateError('Installed certificate acceptance incomplete')
        self.calls.append(endpoint)
        self.after()
        return self.transform(endpoint_for(endpoint, approvals._iso(self.bundle[8]['now'])))


class Observer:
    def __init__(self, probe):
        self.probe = probe
        self.transform = lambda p: p
    def observe(self, *args):
        return self.transform(self.probe.observe(*args))


@pytest.fixture
def certificate_run(security_run):
    c, bundle = security_run[:2]
    assert finish_security(security_run)['steps']['identity_security']['status'] == 'verified'
    pe = c.verifier.pe_probe
    store = Store(bundle[6])
    reader = Reader(bundle, store)
    observer = Observer(certificates.CertificateProbe(store, reader, bundle[6].configuration, lambda: bundle[8]['now']))
    def dependencies(run):
        record = c.get(run, ALICE)
        return tuple(record['steps'][sid]['evidence'][key] for sid, key in [('credentials', 'credentials'), ('core_baseline', 'core'),
            ('network_baseline', 'network'), ('monitoring', 'monitoring'), ('identity_security', 'security')])
    c.verifier = certificates.CertificateVerifier(observer, pe, dependencies, c.verifier)
    calls, callback = [], {'after': lambda: None}
    def execute(command):
        assert bundle[6].active and type(command) is dispatch.PostDeploymentCommand
        command.fence.before_mutation()
        calls.append(command)
        reader.complete = True
        callback['after']()
        return {'status': 'success'}
    bundle[1].post_deployment = execute
    return c, bundle, reader, calls, callback, security_run, store, observer


def advance(f):
    return f[0].advance(f[1][3], ALICE)


def recover(f):
    inner = security_recover(f[5])
    f[0].reconciler = formation.FormationReconciler(f[0].verifier.pe_probe,
        certificates.CertificateReconciler(f[7], f[0].reconciler.other))
    return inner


def test_certificate_workflow_smoke_records_independent_all_endpoint_acceptance(certificate_run):
    c, bundle, reader, calls, *_ = certificate_run
    result = advance(certificate_run)
    assert result['steps']['certificates']['status'] == 'verified'
    assert len(calls) == 1 and calls[0].workflow == 'pe-certificate-baseline'
    assert calls[0].configuration == artifact_for(bundle[4])
    evidence = result['steps']['certificates']['evidence']
    assert evidence['formation']['cluster_uuid'] == evidence['certificates']['clusterUuid'] == result['formedClusterUuid']
    assert {e['address'] for e in reader.calls} == certificates.addresses(bundle[4])
    assert len(certificates.from_summary(evidence['certificates']).endpoints) == 5
    assert PUBLIC_CA.decode().strip() not in json.dumps(c.get(bundle[3], ALICE))
    assert not certificate_run[6].active


@pytest.mark.parametrize('field,value', [('address', '192.0.2.99'), ('port', 443), ('port', True), ('server_name', 'other.example.test'),
    ('leaf_sha256', 'a'*64), ('sans', ()), ('sans', (('DNS', '*.example.test'),)), ('tls_version', 'TLSv1.1'),
    ('cipher_bits', 64), ('cipher_bits', True), ('chain_verified', False), ('hostname_verified', False), ('chain_verified', 1)])
def test_job_success_cannot_replace_exact_trusted_endpoint_acceptance(certificate_run, field, value):
    certificate_run[2].transform = lambda p: replace(p, **{field: value})
    result = advance(certificate_run)
    assert result['status'] == 'uncertain' and result['targetFenceQuarantined']
    assert certificate_run[0].get(certificate_run[1][3], ALICE)['steps']['certificates']['evidence'] is None


@pytest.mark.parametrize('mode', ['not_yet_valid', 'expired', 'near_expiry', 'revoked', 'revocation_leaf', 'revocation_digest', 'revocation_stale', 'revocation_future'])
def test_certificate_validity_and_independent_chain_revocation_are_required(certificate_run, mode):
    now = certificate_run[1][8]['now']
    def transform(p):
        if mode == 'not_yet_valid':
            return replace(p, not_before=approvals._iso(now+timedelta(minutes=1)))
        if mode in {'expired', 'near_expiry'}:
            return replace(p, not_after=approvals._iso(now+timedelta(days=-1 if mode == 'expired' else 29)))
        rev = p.revocation
        if mode == 'revoked':
            rev = replace(rev, chain_good=False)
        elif mode == 'revocation_leaf':
            rev = replace(rev, leaf_sha256='a'*64)
        elif mode == 'revocation_digest':
            rev = replace(rev, report_sha256='invalid')
        else:
            rev = replace(rev, checked_at=approvals._iso(now+timedelta(minutes=-6 if mode == 'revocation_stale' else 1)))
        return replace(p, revocation=rev)
    certificate_run[2].transform = transform
    assert advance(certificate_run)['status'] == 'uncertain'


@pytest.mark.parametrize('field,value', [('run_id', 'other'), ('plan_id', 'other'), ('input_sha256', 'a'*64),
    ('cluster_uuid', '33333333-3333-3333-3333-333333333333'), ('active_references_sha256', 'a'*64),
    ('security_input_sha256', 'a'*64), ('trust_sha256', 'a'*64), ('endpoints', ())])
def test_certificate_evidence_is_complete_and_bound_to_b06_through_b14(certificate_run, field, value):
    certificate_run[7].transform = lambda p: replace(p, **{field: value})
    assert advance(certificate_run)['status'] == 'uncertain'


@pytest.mark.parametrize('minutes', [-6, 1])
def test_certificate_evidence_is_fresh_after_attempt(certificate_run, minutes):
    certificate_run[7].transform = lambda p: replace(p, observed_at=approvals._iso(certificate_run[1][8]['now']+timedelta(minutes=minutes)))
    assert advance(certificate_run)['status'] == 'uncertain'


@pytest.mark.parametrize('mode', ['digest', 'revision', 'trust_revision', 'trust_bytes', 'revoked', 'expired'])
def test_failed_admission_never_launches_or_spends_certificate_dispatch(certificate_run, mode):
    c, bundle, _, calls, *_ = certificate_run
    if mode == 'digest':
        bundle[6].configs['certificates'] += b' '
    elif mode == 'revision':
        bundle[6].revisions[bundle[6].bound[-1]['pe']['name']] = 'changed'
    elif mode == 'trust_revision':
        bundle[6].trust = replace(bundle[6].trust, revision='changed')
    elif mode == 'trust_bytes':
        bundle[6].trust = replace(bundle[6].trust, pem=b'changed')
    elif mode == 'revoked':
        bundle[0].revoke(bundle[2], BOB)
    else:
        bundle[8]['now'] += timedelta(days=2)
    if mode in {'revoked', 'expired'}:
        with pytest.raises(approvals.ApprovalError):
            advance(certificate_run)
    else:
        assert advance(certificate_run)['status'] == 'blocked'
        assert 'dispatch' not in bundle[0].get(bundle[2], ALICE)['stepClaims']['certificates']
    assert not calls


@pytest.mark.parametrize('mode', ['revision', 'trust', 'approval', 'fence'])
def test_changes_during_certificate_handler_cannot_complete(certificate_run, mode):
    c, bundle, _, calls, callback, *_ = certificate_run
    def change():
        if mode == 'revision':
            bundle[6].revisions[bundle[6].bound[-1]['pe']['name']] = 'changed'
        elif mode == 'trust':
            bundle[6].trust = replace(bundle[6].trust, revision='changed')
        elif mode == 'approval':
            bundle[0].revoke(bundle[2], BOB)
        else:
            c.mark_interrupted(bundle[3], c.get(bundle[3], ALICE)['steps']['certificates']['attempt']['id'], ALICE)
    callback['after'] = change
    if mode == 'fence':
        with pytest.raises((controllers.ControllerError, ValueError)):
            advance(certificate_run)
    else:
        assert advance(certificate_run)['status'] == 'uncertain'
    assert len(calls) == 1 and c.get(bundle[3], ALICE)['steps']['certificates']['evidence'] is None


def test_trust_changes_during_independent_handshakes_invalidate_proof_and_close_lease(certificate_run):
    def change():
        certificate_run[1][6].trust = replace(certificate_run[1][6].trust, revision='changed')
    certificate_run[2].after = change
    assert advance(certificate_run)['status'] == 'uncertain'
    assert not certificate_run[6].active


def test_certificate_recovery_smoke_refreshes_all_previous_proofs_without_replay(certificate_run):
    c, bundle, reader, calls, *_ = certificate_run
    reader.transform = lambda p: replace(p, chain_verified=False)
    advance(certificate_run)
    reader.transform = lambda p: p
    recover(certificate_run)
    result = c.reconcile(bundle[3], ALICE)
    assert result['steps']['certificates']['status'] == 'verified' and not result['targetFenceQuarantined']
    assert len(calls) == 1


@pytest.mark.parametrize('mode', ['partial', 'quiescence', 'security_drift', 'trust', 'stale', 'expired'])
def test_certificate_recovery_rejects_partial_or_unknown_state_and_retains_quarantine(certificate_run, mode):
    c, bundle, reader, calls, _, sr, *_ = certificate_run
    reader.transform = lambda p: replace(p, chain_verified=False)
    advance(certificate_run)
    reader.transform = lambda p: p
    inner = recover(certificate_run)
    if mode == 'partial':
        reader.complete = False
    elif mode == 'quiescence':
        inner.transform = lambda p: replace(p, remote_operations_stopped=False)
    elif mode == 'security_drift':
        sr[2].transform = lambda p: replace(p, management_access_verified=False)
    elif mode == 'trust':
        bundle[6].trust = replace(bundle[6].trust, revision='changed')
    elif mode == 'expired':
        bundle[8]['now'] += timedelta(days=2)
    else:
        reader.transform = lambda p: replace(p, revocation=replace(p.revocation, checked_at=approvals._iso(bundle[8]['now']-timedelta(minutes=6))))
    with pytest.raises((recovery.RecoveryError, approvals.ApprovalError)):
        c.reconcile(bundle[3], ALICE)
    assert c.get(bundle[3], ALICE)['targetFenceQuarantined'] and len(calls) == 1


@pytest.mark.parametrize('mode', ['apply', 'csr', 'import', 'secret', 'target', 'old_ref', 'port_bool', 'port_other', 'missing_endpoint',
    'duplicate_endpoint', 'external_endpoint', 'url', 'wildcard', 'tls_old', 'validity_bool', 'validity_short', 'revocation_off', 'latest', 'extra'])
def test_artifact_cannot_enable_csr_import_unknown_targets_or_relax_certificate_policy(setup_dispatch, mode):
    b = setup_dispatch
    config = json.loads(artifact_for(b[4]))
    op = config['plan']['operations'][0]
    p = op['values']
    if mode == 'apply':
        op.update(mode='apply', reviewed=True)
    elif mode in {'csr', 'import'}:
        op.update(id='generate_csr' if mode == 'csr' else 'import_certificate', mode='manual' if mode == 'csr' else 'blocked', reviewed=True)
    elif mode == 'secret':
        p['private_key'] = 'never-store-this'
    elif mode == 'target':
        config['target']['prism_element_ip'] = '192.0.2.99'
    elif mode == 'old_ref':
        config['target']['pe_credential'] = b[4]['credentials']['pe']['name']
    elif mode in {'port_bool', 'port_other'}:
        p['endpoints'][0]['port'] = True if mode == 'port_bool' else 443
    elif mode == 'missing_endpoint':
        p['endpoints'].pop()
    elif mode == 'duplicate_endpoint':
        p['endpoints'][1] = deepcopy(p['endpoints'][0])
    elif mode == 'external_endpoint':
        p['endpoints'][0]['address'] = '192.0.2.99'
    elif mode in {'url', 'wildcard'}:
        p['endpoints'][0]['server_name'] = 'https://example.test/' if mode == 'url' else '*.example.test'
    elif mode == 'tls_old':
        p['minimum_tls'] = 'TLSv1.1'
    elif mode in {'validity_bool', 'validity_short'}:
        p['minimum_validity_days'] = True if mode == 'validity_bool' else 1
    elif mode == 'revocation_off':
        p['revocation'] = 'disabled'
    elif mode == 'latest':
        p['trust_bundle']['version'] = 'latest'
    else:
        config['extra'] = True
    data = plans.canonical_json(config).encode()
    intent = deepcopy(b[4])
    next(v for v in intent['configuration_bindings'] if v['id'] == 'certificates')['sha256'] = hashlib.sha256(data).hexdigest()
    graph = plans.build_graph(intent)
    from tests.deployment_credential_fixtures import proof_for as credential_proof
    import deployment_credentials as credentials
    cs = credentials.validate_evidence(credential_proof(intent, graph, b[3], approvals._iso(b[8]['now'])), intent, graph, b[3],
        '11111111-1111-1111-1111-111111111111')
    with pytest.raises(certificates.CertificateError):
        certificates.parse_artifact(data, intent, graph, cs, b[3], cs['clusterUuid'])


def test_certificate_legacy_mapping_smoke_is_evidence_only_with_csr_manual_and_import_blocked(setup_dispatch):
    import server
    config = json.loads(artifact_for(setup_dispatch[4]))
    steps, errors = server._build_post_foundation_script_steps('pe-certificate-baseline', config)
    assert not errors and len(steps) == 1 and steps[0]['mode'] == 'evidence' and steps[0]['script'] == ''
    assert 'generate_csr' in server.POST_FOUNDATION_MANUAL_OPERATIONS
    assert 'import_certificate' in server.POST_FOUNDATION_BLOCKED_OPERATIONS
    config['plan']['operations'] = [{'id': 'import_certificate', 'mode': 'apply', 'reviewed': True, 'values': {}}]
    assert server._post_foundation_required_errors('pe-certificate-baseline', config)


@pytest.mark.parametrize('field', ['credential_evidence', 'core_evidence', 'network_evidence', 'monitoring_evidence', 'security_evidence'])
def test_b15_dispatch_requires_all_typed_dependency_summaries(setup_dispatch, field):
    receipt = reserve(setup_dispatch, 'certificates')
    with pytest.raises(dispatch.DispatchError):
        invoke(setup_dispatch, receipt, 'certificates', **{field: None})
    assert not setup_dispatch[7]
    assert 'dispatch' not in setup_dispatch[0].get(setup_dispatch[2], ALICE)['stepClaims']['certificates']


def test_concurrent_certificate_dispatch_is_single_use(setup_dispatch):
    receipt = reserve(setup_dispatch, 'certificates')
    def attempt(_):
        try:
            invoke(setup_dispatch, receipt, 'certificates')
            return 'dispatched'
        except approvals.ApprovalError:
            return 'rejected'
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(attempt, range(2))) == ['dispatched', 'rejected']
    assert len(setup_dispatch[7]) == 1
    with pytest.raises(approvals.ApprovalError):
        invoke(setup_dispatch, receipt, 'certificates')


def test_corrupt_certificate_journal_blocks_later_steps(certificate_run):
    c, bundle, *_ = certificate_run
    advance(certificate_run)
    def corrupt(doc):
        doc['runs'][bundle[3]]['steps']['certificates']['evidence']['certificates']['endpoints'][0]['chain_verified'] = False
    c.storage.atomic_update_json(c.path, {}, corrupt)
    with pytest.raises(StorageError):
        c.advance(bundle[3], ALICE)


def test_historical_missing_certificate_metadata_is_inspectable_but_cannot_authorize_next_step(certificate_run):
    c, bundle, *_ = certificate_run
    advance(certificate_run)
    def historical(doc):
        doc['runs'][bundle[3]]['steps']['certificates']['evidence'].pop('certificates')
    c.storage.atomic_update_json(c.path, {}, historical)
    assert c.get(bundle[3], ALICE)['steps']['certificates']['status'] == 'verified'
    with pytest.raises(controllers.ControllerError, match='certificate baseline evidence'):
        advance(certificate_run)


def test_certificate_context_smoke_uses_only_approved_ca_and_requires_hostname_and_tls():
    ref = {'name': 'test-ca', 'version': 'revision-1', 'sha256': hashlib.sha256(PUBLIC_CA).hexdigest()}
    context = certificates.validate_trust(certificates.TrustBundle('test-ca', 'revision-1', PUBLIC_CA), ref, 'TLSv1.3')
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert context.hostname_checks_common_name is False
    assert context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert context.cert_store_stats()['x509_ca'] == 1


@pytest.mark.parametrize('mode', ['invalid_pem', 'private_key', 'wrong_revision', 'wrong_digest'])
def test_invalid_or_changed_trust_material_cannot_build_tls_context(mode):
    pem = b'not PEM' if mode == 'invalid_pem' else b'-----BEGIN PRIVATE KEY-----\nnever-store-this\n-----END PRIVATE KEY-----' if mode == 'private_key' else PUBLIC_CA
    ref = {'name': 'test-ca', 'version': 'revision-1', 'sha256': hashlib.sha256(pem).hexdigest()}
    material = certificates.TrustBundle('test-ca', 'changed' if mode == 'wrong_revision' else 'revision-1', pem)
    if mode == 'wrong_digest':
        ref['sha256'] = 'a'*64
    with pytest.raises(certificates.CertificateError):
        certificates.validate_trust(material, ref, 'TLSv1.2')


@pytest.mark.parametrize('failure', [False, True])
def test_tls_reader_pins_connection_address_and_sni_and_sanitizes_failures(monkeypatch, setup_dispatch, failure):
    policy = certificates.policy_for(json.loads(artifact_for(setup_dispatch[4])))
    endpoint = policy['endpoints'][0]
    endpoint['leaf_sha256'] = hashlib.sha256(b'synthetic-der').hexdigest()
    calls = []
    class Connection:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def getpeercert(self, binary_form=False):
            return b'synthetic-der' if binary_form else {'notBefore': 'Oct 15 00:00:00 2026 GMT', 'notAfter': 'Oct 15 00:00:00 2027 GMT',
                                                       'subjectAltName': (('IP Address', endpoint['server_name']),)}
        def version(self):
            return 'TLSv1.3'
        def cipher(self):
            return ('fixture', 'TLSv1.3', 256)
    def connect(address, timeout):
        calls.append((address, timeout))
        return Connection()
    class Context:
        def wrap_socket(self, raw, server_hostname):
            assert server_hostname == endpoint['server_name']
            if failure:
                raise ssl.SSLCertVerificationError('private target diagnostics')
            return Connection()
    class Revocation:
        def check(self, target, der, trust):
            assert target == endpoint and der == b'synthetic-der'
            return certificates.RevocationEvidence(hashlib.sha256(der).hexdigest(), approvals._iso(setup_dispatch[8]['now']), 'd'*64, True)
    monkeypatch.setattr(certificates.socket, 'create_connection', connect)
    monkeypatch.setattr(certificates, 'validate_trust', lambda *a: Context())
    reader = certificates.TLSReader(Revocation())
    if failure:
        with pytest.raises(certificates.CertificateError) as exc:
            reader.read(endpoint, setup_dispatch[6].trust, policy)
        assert 'private' not in str(exc.value)
    else:
        proof = reader.read(endpoint, setup_dispatch[6].trust, policy)
        assert proof.chain_verified and proof.hostname_verified and proof.leaf_sha256 == hashlib.sha256(b'synthetic-der').hexdigest()
    assert calls == [((endpoint['address'], 9440), 10)]
