"""B10 bounded, reference-only credential lifecycle; trusted adapters only.

No live adapter is installed. Existing standalone password rotation retains its
own scope and gates and is not reclassified as a complete credential lifecycle.
"""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import timedelta
import hashlib
import json
import re
import uuid

import deployment_intent as plans
from deployment_approvals import _instant

CONTRACT = 'deployment-credential-lifecycle.v1'
CONFIRMATION = 'ROTATE DEPLOYMENT CREDENTIALS'
MAX_ARTIFACT = 32768


class CredentialError(ValueError):
    pass


@dataclass(frozen=True)
class SecretMaterial:
    name: str
    revision: str
    username: str = field(repr=False)
    password: str = field(repr=False)


@dataclass(frozen=True)
class CredentialCheck:
    account: str
    login_verified: bool
    policy_verified: bool
    consumers_verified: bool
    metadata_verified: bool


@dataclass(frozen=True)
class CredentialEvidence:
    run_id: str
    plan_id: str
    input_sha256: str
    cluster_uuid: str
    observed_at: str
    artifact: bytes = field(repr=False)
    checks: tuple[CredentialCheck, ...]


def accounts_for(intent):
    target = intent['targets']
    result = {
        'cluster': (intent['credentials']['cluster'], tuple(n['cvm_ip'] for n in target['cluster']['nodes'])),
        'hypervisor': (intent['credentials']['hypervisor'], tuple(n['host_ip'] for n in target['cluster']['nodes'])),
        'pe': (intent['credentials']['pe'], (target['cluster']['virtual_ip'],)),
        'pc': (intent['credentials']['pc'], (target['prism_central']['ip'],)),
    }
    result.update({f'bmc:{n["serial"].casefold()}': (n['bmc_credential'], (n['bmc_ip'],))
                   for n in target['cluster']['nodes']})
    return result


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise CredentialError('Duplicate lifecycle fields')
        value[key] = item
    return value


def parse_artifact(data, intent, graph):
    """Exact bytes are approved by the existing credential_lifecycle digest."""
    try:
        binding = next(b for b in intent['configuration_bindings'] if b['id'] == 'credential_lifecycle')
        if (plans.validate_graph(graph, intent) or type(data) is not bytes or len(data) > MAX_ARTIFACT or
                hashlib.sha256(data).hexdigest() != binding['sha256']):
            raise ValueError()
        artifact = json.loads(data.decode('utf-8'), object_pairs_hook=_unique)
        if (set(artifact) != {'contract', 'accounts', 'external_consumers'} or artifact['contract'] != CONTRACT or
                artifact['external_consumers'] != 'none' or type(artifact['accounts']) is not dict or
                set(artifact['accounts']) != set(accounts_for(intent)) or
                plans.canonical_json(artifact).encode('utf-8') != data):
            raise ValueError()
        current_names = {ref['name'] for ref, _ in accounts_for(intent).values()}
        desired_names = set()
        for key, (current, addresses) in accounts_for(intent).items():
            account = artifact['accounts'][key]
            if set(account) != {'mode', 'current', 'desired', 'ssh_host_keys'} or account['current'] != current:
                raise ValueError()
            desired = account['desired']
            if (type(desired) is not dict or set(desired) != {'name', 'version'} or any(
                    type(v) is not str or not re.fullmatch(plans.IDENTIFIER, v) or len(v) > 128 or
                    v.casefold() in {'latest', 'current', 'default', 'active', 'stable', 'head', 'main', 'master'}
                    for v in desired.values())):
                raise ValueError()
            if key == 'pc':
                if account['mode'] != 'verify_only' or desired != current:
                    raise ValueError()
            elif (account['mode'] != 'rotate' or desired['name'] in current_names or desired['name'] in desired_names):
                raise ValueError()
            desired_names.add(desired['name'])
            pins = account['ssh_host_keys']
            if type(pins) is not dict:
                raise ValueError()
            if key in {'cluster', 'hypervisor'}:
                if set(pins) != set(addresses) or any(type(p) is not str or not re.fullmatch(
                        r'SHA256:[A-Za-z0-9+/]{43}', p) for p in pins.values()):
                    raise ValueError()
            elif pins:
                raise ValueError()
        return artifact
    except Exception:
        raise CredentialError('Approved credential lifecycle artifact is invalid') from None


def validate_evidence(proof, intent, graph, run_id, cluster_uuid, now=None, since=None):
    if type(proof) is not CredentialEvidence:
        raise CredentialError('Independent credential evidence is required')
    step = next(s for s in graph['steps'] if s['id'] == 'credentials')
    if (proof.run_id != run_id or proof.plan_id != graph['plan_id'] or
            proof.input_sha256 != step['input_sha256'] or proof.cluster_uuid != cluster_uuid):
        raise CredentialError('Credential evidence is outside the deployment scope')
    artifact = parse_artifact(proof.artifact, intent, graph)
    if type(proof.checks) is not tuple or len(proof.checks) != len(artifact['accounts']):
        raise CredentialError('Every credential account requires independent verification')
    seen = set()
    for check in proof.checks:
        if (type(check) is not CredentialCheck or check.account not in artifact['accounts'] or check.account in seen or
                any(v is not True for v in (check.login_verified, check.policy_verified,
                                           check.consumers_verified, check.metadata_verified))):
            raise CredentialError('Credential login, policy, consumer or metadata verification is incomplete')
        seen.add(check.account)
    observed = _instant(proof.observed_at)
    if ((now is not None and (observed > now or now-observed > timedelta(minutes=5))) or
            (since is not None and observed < _instant(since))):
        raise CredentialError('Credential evidence is stale')
    return {'runId': run_id, 'planId': graph['plan_id'], 'inputSha256': proof.input_sha256,
            'clusterUuid': proof.cluster_uuid, 'observedAt': proof.observed_at,
            'artifact': artifact, 'verifiedAccounts': sorted(seen)}


def from_summary(summary):
    if (type(summary) is not dict or set(summary) != {'runId', 'planId', 'inputSha256', 'clusterUuid',
            'observedAt', 'artifact', 'verifiedAccounts'} or type(summary['verifiedAccounts']) is not list):
        raise CredentialError('Stored credential evidence is invalid')
    return CredentialEvidence(summary['runId'], summary['planId'], summary['inputSha256'],
        summary['clusterUuid'], summary['observedAt'], plans.canonical_json(summary['artifact']).encode(),
        tuple(CredentialCheck(key, True, True, True, True) for key in summary['verifiedAccounts']))


def desired_refs(summary, intent, graph, run_id, cluster_uuid):
    proof = from_summary(summary)
    validate_evidence(proof, intent, graph, run_id, cluster_uuid)
    return {key: deepcopy(value['desired']) for key, value in summary['artifact']['accounts'].items()}


class CredentialLifecycleHandler:
    """Serial mutation under B05's actual pinned runtime lease.

    adapter.lease(command, material) must preflight all accounts, bind the fence,
    guard every actual mutation including child processes, and enforce existing
    administrator/maintenance/workflow approval and provider-version restrictions.
    No job status or admission receipt substitutes for replacement login evidence.
    """
    def __init__(self, adapter):
        self.adapter = adapter

    def __call__(self, command):
        try:
            from deployment_dispatch import CredentialLifecycleCommand
            if type(command) is not CredentialLifecycleCommand or command.step_id != 'credentials':
                raise CredentialError('Typed credential command is required')
            artifact = parse_artifact(command.configuration, command.intent, command.graph)
            runtime = command.runtime_lease
            material = {}
            for key, account in artifact['accounts'].items():
                for phase in ('current', 'desired'):
                    ref = account[phase]
                    secret = runtime.credential(ref['name'], ref['version'])
                    if (type(secret) is not SecretMaterial or secret.name != ref['name'] or secret.revision != ref['version'] or
                            type(secret.username) is not str or not re.fullmatch(r'[A-Za-z0-9_.@-]{1,128}', secret.username) or
                            type(secret.password) is not str or not secret.password or any(ord(c) < 32 or ord(c) == 127 for c in secret.password)):
                        raise CredentialError('Pinned credential material is unavailable')
                    material[(key, phase)] = secret
                old, new = material[(key, 'current')], material[(key, 'desired')]
                required_user = {'cluster': 'nutanix', 'hypervisor': 'root', 'pe': 'admin'}.get(key)
                if (old.username != new.username or (required_user and old.username != required_user) or
                        (account['mode'] == 'rotate' and old.password == new.password)):
                    raise CredentialError('Credential account or replacement policy differs')

            def check():
                command.fence.before_mutation()
                for account in artifact['accounts'].values():
                    for phase in ('current', 'desired'):
                        ref = account[phase]
                        if runtime.credential_revision(ref['name']) != ref['version']:
                            raise CredentialError('Credential revision changed')

            with self.adapter.lease(command, material) as adapter:
                check()
                if adapter.bind_fence(command.fence) is not None or adapter.preflight() is not None:
                    raise CredentialError('Complete credential preflight is required')
                # All target identity/version/host-key/secret checks precede any write.
                for key in sorted(artifact['accounts']):
                    if artifact['accounts'][key]['mode'] == 'rotate':
                        check()
                        if adapter.check() is not None:
                            raise CredentialError('Credential adapter lease changed')
                        adapter.rotate(key)
                    if adapter.verify_login(key) is not True:
                        raise CredentialError('Replacement credential login is not proven')
                check()
                # Cluster IPMI metadata and scoped runtime consumers must use the
                # desired revisions; unrelated external consumers are unsupported.
                adapter.synchronize_consumers()
                if adapter.check() is not None or adapter.verify_consumers() is not True:
                    raise CredentialError('Credential consumers are not synchronized')
                check()
            return {'status': 'success'}
        except Exception:
            raise CredentialError('Credential lifecycle did not complete; reconcile before retry') from None


class CredentialVerifier:
    """Independent read-only observer, separate from the mutation adapter."""
    def __init__(self, observer, formation_probe, other):
        self.observer, self.formation_probe, self.other = observer, formation_probe, other

    def verify(self, intent, graph, run_id, step_id):
        if step_id != 'credentials':
            return self.other.verify(intent, graph, run_id, step_id)
        from deployment_controller import Verification
        proof = self.observer.observe(intent, graph, run_id)
        artifact = parse_artifact(proof.artifact, intent, graph)
        pe = self.formation_probe.observe(intent, graph, credential_ref=artifact['accounts']['pe']['desired'],
                                         lifecycle_artifact=proof.artifact)
        validate_evidence(proof, intent, graph, run_id, pe.cluster_uuid, self.formation_probe.clock())
        return Verification(run_id, step_id, proof.input_sha256,
                            'credential:'+uuid.uuid4().hex, pe, proof)


class CredentialReconciler:
    """Refresh B10 evidence inside B08 exclusion; never replay partial rotation."""
    def __init__(self, observer, other):
        self.observer, self.other = observer, other

    @contextmanager
    def inspect(self, request, record):
        with self.other.inspect(request, record) as lease:
            proof = lease.evidence
            if request.action == 'resume' and any(s.step_id == 'credentials' for s in proof.verified_steps):
                evidence = self.observer.observe(record['intent'], record['graph'], record['id'])
                validate_evidence(evidence, record['intent'], record['graph'], record['id'],
                                  record['formedClusterUuid'], since=request.started_at)
                proof = replace(proof, verified_steps=tuple(replace(s, credentials=evidence)
                                if s.step_id == 'credentials' else s for s in proof.verified_steps))

            class Lease:
                evidence = proof

                def check(self):
                    return lease.check()

            yield Lease()
