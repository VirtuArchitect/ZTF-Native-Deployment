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
import deployment_workload as workload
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
from tests.deployment_workload_fixtures import artifact_for, compatibility_for, proof_for, state_for
from tests.test_deployment_lifecycle import contract as readiness_contract, readiness_run, advance as finish_readiness, recover as readiness_recover, CompatibilityStore
from tests.deployment_certificate_fixtures import PUBLIC_CA
from tests.deployment_credential_fixtures import proof_for as credential_proof
import deployment_credentials as credentials



@pytest.fixture
def contract(readiness_contract):
    lp, args, b = readiness_contract
    ls = readiness.validate_evidence(lp, *args)
    return proof_for(b[4], b[5], b[3], approvals._iso(b[8]['now'])), (*args, ls), b


class Reader:
    def __init__(self, bundle, secrets, trust, compatibility):
        self.bundle, self.secrets, self.trust, self.compatibility = bundle, secrets, trust, compatibility
        self.complete, self.calls = False, []
        self.transform, self.after = lambda s: s, lambda: None
    def read(self, intent, cluster_uuid, materials, context, policy):
        assert self.secrets.active == 2 and self.trust.active and self.compatibility.active
        assert set(materials) == {'pe', 'pc'} and all(type(v) is credentials.SecretMaterial for v in materials.values())
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname and not context.hostname_checks_common_name
        assert policy['adapter_contract'] == workload.ADAPTER_CONTRACT
        if not self.complete:
            raise workload.WorkloadError('Workload evidence incomplete')
        self.calls.append(cluster_uuid)
        self.after()
        return self.transform(state_for(intent, cluster_uuid, approvals._iso(self.bundle[8]['now'])))


@pytest.fixture
def workload_run(readiness_run):
    c, b = readiness_run[:2]
    assert finish_readiness(readiness_run)['steps']['lifecycle_readiness']['status'] == 'verified'
    secrets, trust, compatibility = Secrets(b[6]), Trust(b[6]), CompatibilityStore(b[6])
    reader = Reader(b, secrets, trust, compatibility)
    observer = Observer(workload.WorkloadProbe(secrets, trust, compatibility, reader, b[6].configuration, lambda: b[8]['now']))
    def dependencies(run):
        record = c.get(run, ALICE)
        return tuple(record['steps'][sid]['evidence'][key] for sid, key in workload.DEPENDENCIES)
    c.verifier = workload.WorkloadVerifier(observer, c.verifier.pe_probe, dependencies, c.verifier)
    calls, callback = [], {'after': lambda: None}
    def execute(command):
        assert b[6].active and type(command) is dispatch.WorkloadStandardsCommand
        command.fence.before_mutation()
        calls.append(command)
        reader.complete = True
        callback['after']()
        return {'status': 'success'}
    b[1].workload_standards = execute
    return c, b, reader, calls, callback, readiness_run, secrets, trust, compatibility, observer


def advance(f):
    return f[0].advance(f[1][3], ALICE)


def recover(f):
    inner = readiness_recover(f[5])
    f[0].reconciler = formation.FormationReconciler(f[0].verifier.pe_probe,
        workload.WorkloadReconciler(f[9], f[0].reconciler.other))
    return inner


def test_workload_workflow_smoke_records_standards_after_b18(workload_run):
    c, b, reader, calls, *_ = workload_run
    result = advance(workload_run)
    assert result['steps']['workload_standards']['status'] == 'verified'
    assert len(calls) == 1 and calls[0].configuration == artifact_for(b[4]) and len(reader.calls) == 1
    summary = result['steps']['workload_standards']['evidence']['workload']
    assert workload.from_summary(summary).state.vms[0].num_vcpus == 2
    assert summary['lifecycleInputSha256'] == result['steps']['lifecycle_readiness']['evidence']['lifecycle']['inputSha256']
    assert 'synthetic-password' not in json.dumps(c.get(b[3], ALICE))
    assert workload_run[6].active == 0 and not workload_run[7].active and not workload_run[8].active


@pytest.mark.parametrize('field,value', [('cluster_uuid','other'), ('pc_uuid','other'), ('inventory_complete',False),
    ('inventory_complete',1), ('registration_connected',False), ('registration_synced',False), ('cluster_healthy',False),
    ('vms',()), ('pe_login_verified',False), ('pc_login_verified',False), ('tls_verified',False),
    ('endpoint_leaf_sha256',()), ('endpoint_tls_versions',())])
def test_workload_scope_health_and_complete_inventory_required(contract, field, value):
    p, args, b = contract
    with pytest.raises(ValueError):
        workload.validate_evidence(replace(p,state=replace(p.state,**{field:value})),*args,now=b[8]['now'])


@pytest.mark.parametrize('field,value', [('uuid','other'), ('name','other'), ('cluster_uuid','other'), ('num_vcpus',4),
    ('num_vcpus',True), ('memory_mib',8192), ('boot_type','LEGACY'), ('secure_boot',False), ('ngt_enabled',False),
    ('power_state','OFF'), ('network_uuids',()), ('storage_container_uuid','55555555-5555-5555-5555-555555555555'),
    ('storage_container_cluster_uuid','other'), ('categories',()), ('pending_task',True), ('pending_task',0)])
def test_vm_standards_exact_identity_placement_and_types(contract,field,value):
    p,args,b=contract
    state=replace(p.state,vms=(replace(p.state.vms[0],**{field:value}),))
    with pytest.raises(ValueError):
        workload.validate_evidence(replace(p,state=state),*args,now=b[8]['now'])


@pytest.mark.parametrize('field,value', [('run_id','other'), ('plan_id','other'), ('input_sha256','f'*64),
    ('cluster_uuid','other'), ('active_references_sha256','f'*64), ('lifecycle_input_sha256','f'*64),
    ('trust_sha256','f'*64), ('compatibility_sha256','f'*64), ('challenge_id','invalid')])
def test_workload_proof_binding(contract,field,value):
    p,args,b=contract
    with pytest.raises(ValueError):
        workload.validate_evidence(replace(p,**{field:value}),*args,now=b[8]['now'])


@pytest.mark.parametrize('minutes',[-6,1])
def test_stale_future_or_pre_attempt_workload_rejected(contract,minutes):
    p,args,b=contract
    with pytest.raises(ValueError):
        workload.validate_evidence(replace(p,observed_at=approvals._iso(b[8]['now']+timedelta(minutes=minutes))),
            *args,now=b[8]['now'],since=approvals._iso(b[8]['now']))


@pytest.mark.parametrize('mode', ['handler', 'digest', 'revision', 'trust', 'matrix_revision', 'matrix_bytes', 'revoked', 'expired'])
def test_failed_admission_does_not_launch_or_spend_workload(workload_run, mode):
    c, b, reader, calls, *_ = workload_run
    if mode == 'handler':
        b[1].workload_standards = None
    elif mode == 'digest':
        b[6].configs['workload'] += b' '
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
            advance(workload_run)
    else:
        assert advance(workload_run)['status'] == 'blocked'
        assert 'dispatch' not in b[0].get(b[2], ALICE)['stepClaims']['workload_standards']
    assert not calls and not reader.calls


@pytest.mark.parametrize('mode', ['revision', 'trust', 'matrix', 'approval', 'fence', 'incomplete'])
def test_handler_success_never_overrides_revisions_approval_fence_or_independent_proof(workload_run, mode):
    c, b, reader, calls, callback, *_ = workload_run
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
            reader.transform = lambda s: replace(s, inventory_complete=False)
        else:
            c.mark_interrupted(b[3], c.get(b[3], ALICE)['steps']['workload_standards']['attempt']['id'], ALICE)
    callback['after'] = change
    if mode == 'fence':
        with pytest.raises((controllers.ControllerError, ValueError)):
            advance(workload_run)
    else:
        result = advance(workload_run)
        assert result['status'] == 'uncertain' and result['targetFenceQuarantined']
    assert len(calls) == 1 and c.get(b[3], ALICE)['steps']['workload_standards']['evidence'] is None


def test_workload_recovery_smoke_refreshes_prior_evidence_without_replay(workload_run):
    c, b, reader, calls, *_ = workload_run
    reader.transform = lambda s: replace(s, inventory_complete=False)
    assert advance(workload_run)['status'] == 'uncertain'
    reader.transform = lambda s: s
    recover(workload_run)
    result = c.reconcile(b[3], ALICE)
    assert result['steps']['workload_standards']['status'] == 'verified' and not result['targetFenceQuarantined']
    assert len(calls) == 1


@pytest.mark.parametrize('mode', ['partial', 'quiescence', 'lifecycle_drift', 'registration_drift', 'hardware_drift', 'matrix', 'expired', 'challenge'])
def test_recovery_requires_complete_fresh_workload_b17_and_b16_continuity(workload_run, mode):
    c, b, reader, calls, *_ = workload_run
    reader.transform = lambda s: replace(s, inventory_complete=False)
    advance(workload_run)
    reader.transform = lambda s: s
    inner = recover(workload_run)
    if mode == 'partial':
        reader.complete = False
    elif mode == 'quiescence':
        inner.transform = lambda p: replace(p, remote_operations_stopped=False)
    elif mode == 'registration_drift':
        workload_run[5][5][2].transform = lambda s: replace(s, pc_matches=())
    elif mode == 'lifecycle_drift':
        workload_run[5][2].transform = lambda s: replace(s, inventory_complete=False)
    elif mode == 'hardware_drift':
        workload_run[5][5][5][2].transform = lambda n: replace(n, health='Warning')
    elif mode == 'matrix':
        b[6].compatibility = replace(b[6].compatibility, revision='changed')
    elif mode == 'challenge':
        workload_run[9].transform = lambda p: replace(p, challenge_id=str(uuid.uuid4()))
    else:
        b[8]['now'] += timedelta(days=2)
    with pytest.raises((recovery.RecoveryError, approvals.ApprovalError)):
        c.reconcile(b[3], ALICE)
    assert c.get(b[3], ALICE)['targetFenceQuarantined'] and len(calls) == 1


@pytest.mark.parametrize('mode', ['apply', 'upgrade', 'reboot', 'refresh', 'extra_operation', 'secret', 'url', 'target', 'old_ref', 'matrix_latest', 'tls', 'leaf'])
def test_workload_artifact_cannot_enable_updates_or_relax_frozen_scope(contract, mode):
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
    next(v for v in intent['configuration_bindings'] if v['id'] == 'workload')['sha256'] = hashlib.sha256(data).hexdigest()
    graph = plans.build_graph(intent)
    cs = credentials.validate_evidence(credential_proof(intent, graph, b[3], approvals._iso(b[8]['now'])), intent, graph, b[3], p.cluster_uuid)
    with pytest.raises(workload.WorkloadError):
        workload.parse_artifact(data, intent, graph, cs, args[-4], b[3], p.cluster_uuid)


@pytest.mark.parametrize('field', ['credential_evidence', 'core_evidence', 'network_evidence', 'monitoring_evidence', 'security_evidence',
                                  'certificate_evidence', 'hardware_evidence', 'registration_evidence', 'lifecycle_evidence'])
def test_dispatch_requires_all_b10_b17_typed_summaries(setup_dispatch, field):
    b = setup_dispatch
    b[1].workload_standards = lambda command: b[7].append(command)
    receipt = reserve(b, 'workload_standards')
    with pytest.raises(dispatch.DispatchError):
        invoke(b, receipt, 'workload_standards', **{field: None})
    assert not b[7] and 'dispatch' not in b[0].get(b[2], ALICE)['stepClaims']['workload_standards']


def test_dedicated_workload_dispatch_has_no_legacy_fallback_and_is_single_use(setup_dispatch):
    from concurrent.futures import ThreadPoolExecutor
    b = setup_dispatch
    def handler(command):
        assert type(command) is dispatch.WorkloadStandardsCommand and b[6].active
        b[7].append(command)
        return 'workload-returned'
    b[1].workload_standards = handler
    b[1].post_deployment = lambda command: pytest.fail('Generic handler must not receive workload standards')
    receipt = reserve(b, 'workload_standards')
    def attempt(_):
        try:
            invoke(b, receipt, 'workload_standards')
            return 'dispatched'
        except approvals.ApprovalError:
            return 'rejected'
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(attempt, range(2))) == ['dispatched', 'rejected']
    assert len(b[7]) == 1 and b[7][0].configuration == artifact_for(b[4])
    with pytest.raises(approvals.ApprovalError):
        invoke(b, receipt, 'workload_standards')


@pytest.mark.parametrize('mode', ['corrupt', 'historical'])
def test_stored_workload_cannot_be_bypassed_for_later_steps(workload_run, mode):
    c, b, *_ = workload_run
    advance(workload_run)
    def change(doc):
        evidence = doc['runs'][b[3]]['steps']['workload_standards']['evidence']
        if mode == 'corrupt':
            evidence['workload']['state']['inventory_complete'] = False
        else:
            evidence.pop('workload')
    c.storage.atomic_update_json(c.path, {}, change)
    if mode == 'corrupt':
        with pytest.raises(StorageError):
            c.advance(b[3], ALICE)
    else:
        assert c.get(b[3], ALICE)['steps']['workload_standards']['status'] == 'verified'
        with pytest.raises(controllers.ControllerError, match='workload standards'):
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
    probe = workload.WorkloadProbe(secrets, trust, compatibility, reader, b[6].configuration, lambda: b[8]['now'])
    with pytest.raises(workload.WorkloadError, match='not proven'):
        probe.observe(b[4], b[5], b[3], *args[4:])
    assert secrets.active == 0 and not trust.active and not compatibility.active


@pytest.mark.parametrize('mode', ['matrix', 'revision', 'trust', 'expiry'])
def test_inputs_are_rechecked_after_runtime_context_before_consumption(setup_dispatch, mode):
    b = setup_dispatch
    b[1].workload_standards = lambda command: b[7].append(command)
    receipt = reserve(b, 'workload_standards')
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
        invoke(b, receipt, 'workload_standards')
    assert not b[7] and 'dispatch' not in b[0].get(b[2], ALICE)['stepClaims']['workload_standards']



@pytest.mark.parametrize('mode', ['empty','duplicate','extra_vm_field','cpu_bool','memory_bool','legacy_secure_boot',
    'duplicate_network','empty_categories','category_command','unknown_network','duplicate_category','duplicate_readback'])
def test_strict_workload_manifest_and_associations(contract,mode):
    p,args,b=contract
    config=json.loads(artifact_for(b[4]))
    policy=config['plan']['operations'][0]['values']
    vm=policy['vms'][0]
    if mode=='unknown_network':
        policy['vms'][0]['network_uuids']=['55555555-5555-5555-5555-555555555555']
        with pytest.raises(workload.WorkloadError,match='network'):
            workload.validate_policy_dependencies(policy,args[6],args[-1])
        return
    if mode in {'duplicate_category','duplicate_readback'}:
        v=p.state.vms[0]
        state=replace(p.state,vms=((replace(v,categories=(*v.categories,*v.categories)),) if mode=='duplicate_category' else (v,v)))
        with pytest.raises(ValueError):
            workload.validate_evidence(replace(p,state=state),*args)
        return
    if mode=='empty':policy['vms']=[]
    elif mode=='duplicate':policy['vms'].append(deepcopy(vm))
    elif mode=='extra_vm_field':vm['command']='forbidden'
    elif mode=='cpu_bool':vm['num_vcpus']=True
    elif mode=='memory_bool':vm['memory_mib']=True
    elif mode=='legacy_secure_boot':vm['boot_type']='LEGACY'
    elif mode=='duplicate_network':vm['network_uuids']*=2
    elif mode=='empty_categories':vm['categories']={}
    else:vm['categories']={'Environment':'$(command)'}
    data=plans.canonical_json(config).encode()
    changed=deepcopy(b[4])
    next(v for v in changed['configuration_bindings'] if v['id']=='workload')['sha256']=hashlib.sha256(data).hexdigest()
    graph=plans.build_graph(changed)
    cs=credentials.validate_evidence(credential_proof(changed,graph,b[3],p.observed_at),changed,graph,b[3],p.cluster_uuid)
    with pytest.raises(workload.WorkloadError):
        workload.parse_artifact(data,changed,graph,cs,args[-4],b[3],p.cluster_uuid)


def test_workload_summary_roundtrip_and_b18_snapshot_continuity(contract):
    p,args,b=contract
    summary=workload.validate_evidence(p,*args)
    assert workload.from_summary(json.loads(json.dumps(summary)))==p
    policy=deepcopy(summary['artifact']['plan']['operations'][0]['values'])
    policy['compatibility']['version']='revision-2'
    with pytest.raises(workload.WorkloadError,match='lifecycle snapshot'):
        workload.validate_policy_dependencies(policy,args[6],args[-1])


@pytest.mark.parametrize('mode',['challenge','since','formation','typed'])
def test_verification_requires_fresh_independent_scope(workload_run,mode):
    c,b,reader,calls,callback,*_=workload_run
    original=c.verifier.verify
    def change(*values):
        result=original(*values)
        if mode=='typed':return replace(result,workload=None)
        if mode=='formation':return replace(result,formation=None)
        return replace(result,workload=replace(result.workload,observed_at=approvals._iso(b[8]['now']-timedelta(seconds=1))))
    if mode=='challenge':
        reader.transform=lambda s: replace(s,inventory_complete=False)
        assert advance(workload_run)['status']=='uncertain'
        reader.transform=lambda s:s
        recover(workload_run)
        workload_run[9].transform=lambda p:replace(p,challenge_id=str(uuid.uuid4()))
        with pytest.raises(recovery.RecoveryError):c.reconcile(b[3],ALICE)
    else:
        c.verifier.verify=change
        assert advance(workload_run)['status']=='uncertain'
    assert len(calls)==1 and c.get(b[3],ALICE)['targetFenceQuarantined']
