"""B16 synthetic pinned hardware readback, admission and recovery tests."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import hashlib
import json
import ssl
import pytest
import deployment_hardware as hardware
import deployment_credentials as credentials
import deployment_approvals as approvals
import deployment_controller as controllers
import deployment_dispatch as dispatch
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
from tests.test_deployment_security import security_run
from tests.test_deployment_certificates import certificate_run, advance as finish_certificate, recover as certificate_recover, Observer
from tests.deployment_hardware_fixtures import artifact_for, node_for
from tests.deployment_credential_fixtures import proof_for as credential_proof
from tests.deployment_certificate_fixtures import PUBLIC_CA


class Secrets:
    def __init__(self, runtime):
        self.runtime, self.active = runtime, 0
    @contextmanager
    def acquire(self, name, revision):
        store = self
        class Lease:
            credential = credentials.SecretMaterial(name, revision, 'root', 'synthetic-password')
            def check(self):
                assert store.active
                if store.runtime.revisions[name] != revision:
                    raise ValueError('private secret store error')
        self.active += 1
        try:
            yield Lease()
        finally:
            self.active -= 1


class Trust:
    def __init__(self, runtime):
        self.runtime, self.active = runtime, False
    @contextmanager
    def acquire(self, name, revision):
        store = self
        class Lease:
            material = store.runtime.hardware_trust
            def check(self):
                assert store.active
                if store.runtime.hardware_trust != self.material or self.material.name != name or self.material.revision != revision:
                    raise ValueError('private trust error')
        self.active = True
        try:
            yield Lease()
        finally:
            self.active = False


class Reader:
    def __init__(self, bundle, secrets, trust):
        self.bundle, self.secrets, self.trust = bundle, secrets, trust
        self.complete, self.calls = False, []
        self.transform, self.after = lambda n: n, lambda: None
    def read_node(self, n, bmc, host, context, policy):
        assert self.secrets.active == 4 and self.trust.active
        assert bmc.name == n['bmc_credential']['name'] and bmc.revision == n['bmc_credential']['version']
        assert host.username == 'root' and host.password == bmc.password == 'synthetic-password'
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname and not context.hostname_checks_common_name
        assert policy['adapter_contract'] == hardware.ADAPTER_CONTRACT
        if not self.complete:
            raise hardware.HardwareError('Inventory incomplete')
        self.calls.append(n)
        self.after()
        return self.transform(node_for(n, self.bundle[4], approvals._iso(self.bundle[8]['now'])))


@pytest.fixture
def contract(setup_dispatch):
    from tests.deployment_core_fixtures import proof_for as core_proof
    from tests.deployment_network_fixtures import proof_for as network_proof
    from tests.deployment_monitoring_fixtures import proof_for as monitoring_proof
    from tests.deployment_security_fixtures import proof_for as security_proof
    from tests.deployment_certificate_fixtures import proof_for as certificate_proof
    from tests.deployment_hardware_fixtures import proof_for
    import deployment_core as core
    import deployment_network as network
    import deployment_monitoring as monitoring
    import deployment_security as security
    import deployment_certificates as certificates
    b = setup_dispatch
    i, g, r, now = b[4], b[5], b[3], approvals._iso(b[8]['now'])
    uid = '11111111-1111-1111-1111-111111111111'
    deps = [credentials.validate_evidence(credential_proof(i, g, r, now), i, g, r, uid)]
    for module, factory in ((core, core_proof), (network, network_proof), (monitoring, monitoring_proof),
                            (security, security_proof), (certificates, certificate_proof)):
        deps.append(module.validate_evidence(factory(i, g, r, now), i, g, r, uid, *deps))
    return proof_for(i, g, r, now), (i, g, r, uid, *deps), b


@pytest.fixture
def hardware_run(certificate_run):
    c, bundle = certificate_run[:2]
    assert finish_certificate(certificate_run)['steps']['certificates']['status'] == 'verified'
    secrets, trust = Secrets(bundle[6]), Trust(bundle[6])
    reader = Reader(bundle, secrets, trust)
    observer = Observer(hardware.HardwareProbe(secrets, trust, reader, bundle[6].configuration, lambda: bundle[8]['now']))
    def dependencies(run):
        record = c.get(run, ALICE)
        return tuple(record['steps'][sid]['evidence'][key] for sid, key in [('credentials', 'credentials'), ('core_baseline', 'core'),
            ('network_baseline', 'network'), ('monitoring', 'monitoring'), ('identity_security', 'security'), ('certificates', 'certificates')])
    c.verifier = hardware.HardwareVerifier(observer, c.verifier.pe_probe, dependencies, c.verifier)
    calls, callback = [], {'after': lambda: None}
    def execute(command):
        assert bundle[6].active and type(command) is dispatch.PostDeploymentCommand
        command.fence.before_mutation()
        calls.append(command)
        reader.complete = True
        callback['after']()
        return {'status': 'success'}
    bundle[1].post_deployment = execute
    return c, bundle, reader, calls, callback, certificate_run, secrets, trust, observer


def advance(f):
    return f[0].advance(f[1][3], ALICE)


def recover(f):
    inner = certificate_recover(f[5])
    f[0].reconciler = formation.FormationReconciler(f[0].verifier.pe_probe,
        hardware.HardwareReconciler(f[8], f[0].reconciler.other))
    return inner


def test_hardware_workflow_smoke_records_all_nodes_and_uuid_continuity(hardware_run):
    c, b, reader, calls, *_ = hardware_run
    result = advance(hardware_run)
    assert result['steps']['hardware_oob']['status'] == 'verified'
    assert len(calls) == 1 and calls[0].configuration == artifact_for(b[4])
    assert calls[0].workflow == 'hardware-out-of-band-baseline' and len(reader.calls) == 3
    summary = result['steps']['hardware_oob']['evidence']['hardware']
    assert len(hardware.from_summary(summary).nodes) == len(result['formedHardwareIds']) == 3
    assert summary['clusterUuid'] == result['formedClusterUuid']
    persisted = json.dumps(c.get(b[3], ALICE))
    assert 'synthetic-password' not in persisted and PUBLIC_CA.decode().strip() not in persisted
    assert hardware_run[6].active == 0 and not hardware_run[7].active


@pytest.mark.parametrize('field,value', [('serial', 'other'), ('host_serial', 'other'), ('system_uuid', 'invalid'),
    ('system_uuid', '00000000-0000-0000-0000-000000000000'), ('host_system_uuid', 'other'),
    ('bmc_ip', '192.0.2.99'), ('host_bmc_ip', '192.0.2.99'), ('host_ip', '192.0.2.99'), ('cvm_ip', '192.0.2.99'),
    ('vendor', 'other'), ('model', 'other'), ('firmware', {}), ('boot_mode', 'Legacy'), ('host_boot_mode', 'Legacy'),
    ('secure_boot_enabled', False), ('host_secure_boot_enabled', False), ('secure_boot_enabled', 1),
    ('power_state', 'Off'), ('health', 'Warning'), ('pending_changes', True), ('pending_changes', 0),
    ('bmc_certificate_sha256', 'f'*64), ('tls_version', 'TLSv1.1'), ('tls_verified', False), ('tls_verified', 1),
    ('bmc_login_verified', False), ('host_login_verified', False), ('host_ssh_key_sha256', 'SHA256:'+'b'*43)])
def test_exact_node_readback_required(contract, field, value):
    proof, args, b = contract
    nodes = (replace(proof.nodes[0], **{field: value}), *proof.nodes[1:])
    with pytest.raises(ValueError):
        hardware.validate_evidence(replace(proof, nodes=nodes), *args, b[8]['now'])


@pytest.mark.parametrize('field,value', [('run_id', 'other'), ('plan_id', 'other'), ('input_sha256', 'f'*64),
    ('cluster_uuid', '33333333-3333-3333-3333-333333333333'), ('active_references_sha256', 'f'*64),
    ('certificate_input_sha256', 'f'*64), ('trust_sha256', 'f'*64), ('nodes', ())])
def test_scope_and_complete_typed_evidence_required(contract, field, value):
    proof, args, b = contract
    with pytest.raises(ValueError):
        hardware.validate_evidence(replace(proof, **{field: value}), *args, b[8]['now'])


@pytest.mark.parametrize('mode', ['node_stale', 'future', 'stale', 'duplicate_node', 'duplicate_uuid'])
def test_fresh_unique_three_node_observations_required(contract, mode):
    proof, args, b = contract
    def transform(p):
        if mode in {'future', 'stale'}:
            return replace(p, observed_at=approvals._iso(b[8]['now']+timedelta(minutes=1 if mode == 'future' else -6)))
        nodes = list(p.nodes)
        if mode == 'node_stale':
            nodes[0] = replace(nodes[0], observed_at=approvals._iso(b[8]['now']-timedelta(minutes=6)))
        elif mode == 'duplicate_node':
            nodes[1] = nodes[0]
        else:
            nodes[1] = replace(nodes[1], system_uuid=nodes[0].system_uuid, host_system_uuid=nodes[0].system_uuid)
        return replace(p, nodes=tuple(nodes))
    with pytest.raises(ValueError):
        hardware.validate_evidence(transform(proof), *args, b[8]['now'])


@pytest.mark.parametrize('mode', ['digest', 'bmc_revision', 'trust_revision', 'trust_bytes', 'revoked', 'expired'])
def test_admission_failure_never_launches_or_spends(hardware_run, mode):
    c, b, _, calls, *_ = hardware_run
    if mode == 'digest':
        b[6].configs['hardware'] += b' '
    elif mode == 'bmc_revision':
        key = next(k for k in b[6].bound[-1] if k.startswith('bmc:'))
        b[6].revisions[b[6].bound[-1][key]['name']] = 'changed'
    elif mode.startswith('trust_'):
        b[6].hardware_trust = replace(b[6].hardware_trust, **({'revision': 'changed'} if mode == 'trust_revision' else {'pem': b'changed'}))
    elif mode == 'revoked':
        b[0].revoke(b[2], BOB)
    else:
        b[8]['now'] += timedelta(days=2)
    if mode in {'revoked', 'expired'}:
        with pytest.raises(approvals.ApprovalError):
            advance(hardware_run)
    else:
        assert advance(hardware_run)['status'] == 'blocked'
        assert 'dispatch' not in b[0].get(b[2], ALICE)['stepClaims']['hardware_oob']
    assert not calls


@pytest.mark.parametrize('mode', ['revision', 'trust', 'approval', 'fence'])
def test_handler_races_cannot_complete(hardware_run, mode):
    c, b, _, calls, callback, *_ = hardware_run
    def change():
        if mode == 'revision':
            key = next(k for k in b[6].bound[-1] if k.startswith('bmc:'))
            b[6].revisions[b[6].bound[-1][key]['name']] = 'changed'
        elif mode == 'trust':
            b[6].hardware_trust = replace(b[6].hardware_trust, revision='changed')
        elif mode == 'approval':
            b[0].revoke(b[2], BOB)
        else:
            c.mark_interrupted(b[3], c.get(b[3], ALICE)['steps']['hardware_oob']['attempt']['id'], ALICE)
    callback['after'] = change
    if mode == 'fence':
        with pytest.raises((controllers.ControllerError, ValueError)):
            advance(hardware_run)
    else:
        assert advance(hardware_run)['status'] == 'uncertain'
    assert len(calls) == 1 and c.get(b[3], ALICE)['steps']['hardware_oob']['evidence'] is None


@pytest.mark.parametrize('mode', ['secret', 'trust'])
def test_pinned_leases_rechecked_after_independent_reads(hardware_run, mode):
    b = hardware_run[1]
    def change():
        if mode == 'secret':
            key = next(k for k in b[6].bound[-1] if k.startswith('bmc:'))
            b[6].revisions[b[6].bound[-1][key]['name']] = 'changed'
        else:
            b[6].hardware_trust = replace(b[6].hardware_trust, revision='changed')
    hardware_run[2].after = change
    assert advance(hardware_run)['status'] == 'uncertain'
    assert hardware_run[6].active == 0 and not hardware_run[7].active


def test_recovery_smoke_refreshes_previous_proofs_without_replay(hardware_run):
    c, b, reader, calls, *_ = hardware_run
    reader.transform = lambda n: replace(n, health='Warning')
    advance(hardware_run)
    reader.transform = lambda n: n
    recover(hardware_run)
    result = c.reconcile(b[3], ALICE)
    assert result['steps']['hardware_oob']['status'] == 'verified' and not result['targetFenceQuarantined']
    assert len(result['formedHardwareIds']) == 3 and len(calls) == 1


@pytest.mark.parametrize('mode', ['partial', 'quiescence', 'certificate_drift', 'trust', 'stale', 'expired', 'uuid_replacement'])
def test_recovery_requires_complete_fresh_evidence_and_continuity(hardware_run, mode):
    c, b, reader, calls, *_ = hardware_run
    if mode == 'uuid_replacement':
        assert advance(hardware_run)['steps']['hardware_oob']['status'] == 'verified'
        c.stop(b[3], ALICE)
        reader.transform = lambda n: replace(n, system_uuid='33333333-3333-3333-3333-333333333333', host_system_uuid='33333333-3333-3333-3333-333333333333') if n.serial == b[4]['targets']['cluster']['nodes'][0]['serial'] else n
    else:
        reader.transform = lambda n: replace(n, health='Warning')
        advance(hardware_run)
        reader.transform = lambda n: n
    inner = recover(hardware_run)
    if mode == 'partial':
        reader.complete = False
    elif mode == 'quiescence':
        inner.transform = lambda p: replace(p, remote_operations_stopped=False)
    elif mode == 'certificate_drift':
        hardware_run[5][2].transform = lambda p: replace(p, chain_verified=False)
    elif mode == 'trust':
        b[6].hardware_trust = replace(b[6].hardware_trust, revision='changed')
    elif mode == 'expired':
        b[8]['now'] += timedelta(days=2)
    elif mode == 'stale':
        reader.transform = lambda n: replace(n, observed_at=approvals._iso(b[8]['now']-timedelta(minutes=6)))
    with pytest.raises((recovery.RecoveryError, approvals.ApprovalError)):
        c.reconcile(b[3], ALICE)
    assert len(calls) == 1
    if mode != 'uuid_replacement':
        assert c.get(b[3], ALICE)['targetFenceQuarantined']


@pytest.mark.parametrize('mode', ['apply', 'bmc_rotation', 'bios', 'power', 'secret', 'target', 'old_ref', 'port', 'port_bool',
    'missing_node', 'duplicate_node', 'ssh_pin', 'url', 'tls_old', 'secure_bool', 'legacy_secure', 'latest', 'extra'])
def test_artifact_cannot_enable_mutations_or_relax_frozen_policy(setup_dispatch, mode):
    b = setup_dispatch
    config = json.loads(artifact_for(b[4]))
    op = config['plan']['operations'][0]
    p = op['values']
    if mode == 'apply':
        op.update(mode='apply', reviewed=True)
    elif mode in {'bmc_rotation', 'bios'}:
        op.update(id='bmc_credential_rotation' if mode == 'bmc_rotation' else 'bios_secure_boot_intent', reviewed=True)
    elif mode in {'power', 'secret', 'extra'}:
        p[{'power': 'power_reset', 'secret': 'password', 'extra': 'unknown'}[mode]] = True
    elif mode == 'target':
        p['nodes'][0]['bmc_ip'] = '192.0.2.99'
    elif mode == 'old_ref':
        p['nodes'][0]['bmc_credential'] = b[4]['targets']['cluster']['nodes'][0]['bmc_credential']
    elif mode in {'port', 'port_bool'}:
        p['nodes'][0]['bmc_https_port'] = 9440 if mode == 'port' else True
    elif mode == 'missing_node':
        p['nodes'].pop()
    elif mode == 'duplicate_node':
        p['nodes'][1] = deepcopy(p['nodes'][0])
    elif mode == 'ssh_pin':
        p['nodes'][0]['host_ssh_key_sha256'] = 'SHA256:'+'b'*43
    elif mode == 'url':
        p['nodes'][0]['bmc_server_name'] = 'https://example.test/'
    elif mode == 'tls_old':
        p['minimum_tls'] = 'TLSv1.1'
    elif mode == 'secure_bool':
        p['secure_boot_required'] = 1
    elif mode == 'legacy_secure':
        p['boot_mode'] = 'Legacy'
    else:
        p['trust_bundle']['version'] = 'latest'
    data = plans.canonical_json(config).encode()
    intent = deepcopy(b[4])
    next(v for v in intent['configuration_bindings'] if v['id'] == 'hardware')['sha256'] = hashlib.sha256(data).hexdigest()
    graph = plans.build_graph(intent)
    cs = credentials.validate_evidence(credential_proof(intent, graph, b[3], approvals._iso(b[8]['now'])), intent, graph, b[3],
        '11111111-1111-1111-1111-111111111111')
    with pytest.raises(hardware.HardwareError):
        hardware.parse_artifact(data, intent, graph, cs, b[3], cs['clusterUuid'])


@pytest.mark.parametrize('field', ['credential_evidence', 'core_evidence', 'network_evidence', 'monitoring_evidence', 'security_evidence', 'certificate_evidence'])
def test_dispatch_requires_all_typed_dependencies(setup_dispatch, field):
    receipt = reserve(setup_dispatch, 'hardware_oob')
    with pytest.raises(dispatch.DispatchError):
        invoke(setup_dispatch, receipt, 'hardware_oob', **{field: None})
    assert not setup_dispatch[7]
    assert 'dispatch' not in setup_dispatch[0].get(setup_dispatch[2], ALICE)['stepClaims']['hardware_oob']


def test_legacy_mapping_keeps_bmc_rotation_and_bios_blocked(setup_dispatch):
    import server
    config = json.loads(artifact_for(setup_dispatch[4]))
    steps, errors = server._build_post_foundation_script_steps('hardware-out-of-band-baseline', config)
    assert not errors and len(steps) == 1 and steps[0]['mode'] == 'evidence' and steps[0]['script'] == ''
    for operation in ('bmc_credential_rotation', 'bios_secure_boot_intent'):
        assert operation in server.POST_FOUNDATION_BLOCKED_OPERATIONS
        config['plan']['operations'] = [{'id': operation, 'mode': 'apply', 'reviewed': True, 'values': {}}]
        assert server._post_foundation_required_errors('hardware-out-of-band-baseline', config)


@pytest.mark.parametrize('mode', ['uuid', 'missing_ids', 'null_ids', 'orphan_ids', 'node_proof'])
def test_corrupt_hardware_journal_blocks_later_execution(hardware_run, mode):
    c, b, *_ = hardware_run
    advance(hardware_run)
    def corrupt(doc):
        r = doc['runs'][b[3]]
        if mode == 'uuid':
            r['formedHardwareIds'][next(iter(r['formedHardwareIds']))] = '33333333-3333-3333-3333-333333333333'
        elif mode == 'missing_ids':
            r.pop('formedHardwareIds')
        elif mode == 'null_ids':
            r['formedHardwareIds'] = None
        elif mode == 'orphan_ids':
            r['steps']['hardware_oob']['evidence'].pop('hardware')
        else:
            r['steps']['hardware_oob']['evidence']['hardware']['nodes'][0]['pending_changes'] = True
    c.storage.atomic_update_json(c.path, {}, corrupt)
    with pytest.raises(StorageError):
        c.advance(b[3], ALICE)


@pytest.mark.parametrize('mode', ['untyped_secret', 'wrong_revision', 'wrong_username', 'empty_password',
                                  'tls_hostname', 'tls_minimum', 'tls_maximum'])
def test_actual_pinned_secret_material_and_tls_context_are_required(contract, mode):
    proof, args, b = contract
    secrets, trust = Secrets(b[6]), Trust(b[6])
    reader = Reader(b, secrets, trust)
    reader.complete = True
    original = secrets.acquire
    @contextmanager
    def changed(name, revision):
        with original(name, revision) as lease:
            if mode == 'untyped_secret':
                lease.credential = object()
            elif mode == 'wrong_revision':
                lease.credential = replace(lease.credential, revision='other')
            elif mode == 'wrong_username':
                lease.credential = replace(lease.credential, username='untrusted')
            elif mode == 'empty_password':
                lease.credential = replace(lease.credential, password='')
            yield lease
    secrets.acquire = changed
    read = reader.read_node
    def weakening(n, bmc, host, context, policy):
        result = read(n, bmc, host, context, policy)
        if mode == 'tls_hostname':
            context.check_hostname = False
        elif mode == 'tls_minimum':
            context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        elif mode == 'tls_maximum':
            context.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED
        return result
    reader.read_node = weakening
    probe = hardware.HardwareProbe(secrets, trust, reader, b[6].configuration, lambda: b[8]['now'])
    with pytest.raises(hardware.HardwareError, match='not proven'):
        probe.observe(b[4], b[5], b[3], *args[4:])
    assert secrets.active == 0 and not trust.active


def test_concurrent_dispatch_and_replay_are_single_use(setup_dispatch):
    from concurrent.futures import ThreadPoolExecutor
    b = setup_dispatch
    receipt = reserve(b, 'hardware_oob')
    def attempt(_):
        try:
            invoke(b, receipt, 'hardware_oob')
            return 'dispatched'
        except approvals.ApprovalError:
            return 'rejected'
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(attempt, range(2))) == ['dispatched', 'rejected']
    assert len(b[7]) == 1
    with pytest.raises(approvals.ApprovalError):
        invoke(b, receipt, 'hardware_oob')


def test_historical_missing_hardware_metadata_is_inspectable_but_blocks_next_step(hardware_run):
    c, b, *_ = hardware_run
    advance(hardware_run)
    def historical(doc):
        r = doc['runs'][b[3]]
        r['steps']['hardware_oob']['evidence'].pop('hardware')
        r.pop('formedHardwareIds')
    c.storage.atomic_update_json(c.path, {}, historical)
    assert c.get(b[3], ALICE)['steps']['hardware_oob']['status'] == 'verified'
    with pytest.raises(controllers.ControllerError, match='hardware/OOB'):
        c.advance(b[3], ALICE)
