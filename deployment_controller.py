"""B06 durable serial controller; no live provider or automatic mutation retries.

State is independent of B03's immutable planning graph and B04's authorization
ledger. The storage transaction reserves work before effects; failure after
reservation is uncertain and never automatically replayed across a restart.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Callable, Protocol
import uuid

import deployment_intent as plans
import deployment_formation as formation
import deployment_credentials as credentials
import deployment_core as core
import deployment_network as network
import deployment_monitoring as monitoring
import deployment_security as security
import deployment_certificates as certificates
import deployment_hardware as hardware
import deployment_registration as registration
import deployment_lifecycle as lifecycle
import deployment_workload as workload
import deployment_locks as locks
import deployment_reconciliation as recovery
from deployment_approvals import DeploymentApprovalService, _actor, _iso
from deployment_dispatch import DeploymentDispatcher, POST_BINDINGS
from storage_backend import StorageError

VERSION = '1.0'
JOURNAL_VERSION = '1.2'
MAX_RUNS = 1000
MAX_ATTEMPTS = 20
STATES = {'pending', 'running', 'blocked', 'uncertain', 'failed', 'verified', 'stopped', 'retired'}
CONTROL_STEPS = {'preflight', 'verify_formation', 'acceptance', 'handoff'}


class ControllerError(ValueError):
    def __init__(self, message, status=409):
        self.status = status
        super().__init__(message)


@dataclass(frozen=True)
class Verification:
    run_id: str
    step_id: str
    input_sha256: str
    evidence_id: str
    formation: formation.FormationEvidence | None = None
    credentials: credentials.CredentialEvidence | None = None
    core: core.CoreEvidence | None = None
    network: network.NetworkEvidence | None = None
    monitoring: monitoring.MonitoringEvidence | None = None
    security: security.SecurityEvidence | None = None
    certificates: certificates.CertificateEvidence | None = None
    hardware: hardware.HardwareEvidence | None = None
    registration: registration.RegistrationEvidence | None = None
    lifecycle: lifecycle.LifecycleEvidence | None = None
    workload: workload.WorkloadEvidence | None = None


class DeploymentVerifier(Protocol):
    def verify(self, intent: dict, graph: dict, run_id: str, step_id: str) -> Verification:
        """Independent, trusted read-back bound to this attempt's run and inputs.

        For handoff also verify recorded owner acceptance; for preflight verify
        the complete hardware/software/runtime profile. Never accept job status
        or a client assertion as verification evidence.
        """
        ...


class DeploymentController:
    def __init__(self, storage, directory: Path, approvals: DeploymentApprovalService,
                 dispatcher_factory: Callable[[str, dict], DeploymentDispatcher] | None = None,
                 verifier: DeploymentVerifier | None = None, clock=None,
                 reconciler: recovery.DeploymentReconciler | None = None):
        self.storage = storage
        self.path = directory / 'deployment-runs.json'
        self.approvals = approvals
        self.dispatcher_factory = dispatcher_factory
        self.verifier = verifier
        self.reconciler = reconciler
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.worker_id = str(uuid.uuid4())

    def _now(self):
        value = self.clock()
        if value.tzinfo is None:
            raise StorageError('Deployment clock must be timezone aware')
        return _iso(value)

    def _document_transaction(self, operation):
        def apply(document):
            if type(document) is not dict or type(document.get('runs')) is not dict:
                raise StorageError('Deployment state is invalid')
            if document.get('contractVersion') == VERSION and set(document) == {'contractVersion', 'runs'}:
                # Upgrade atomically; protect previously started work before any
                # new reservation. Conflicting legacy owners fail the migration.
                document.update(contractVersion=JOURNAL_VERSION, fenceSequence=0, targetLocks={})
                try:
                    for run_id, record in document['runs'].items():
                        self._record(document['runs'], run_id, {'role': 'admin', 'username': record['requestedBy']})
                        if record['status'] != 'verified' and any(s['attempts'] for s in record['steps'].values()):
                            locks.acquire(document, record)
                            if record['status'] in {'running', 'uncertain', 'stopped', 'failed'}:
                                locks.quarantine(document, record)
                except (KeyError, TypeError, ValueError):
                    raise StorageError('Legacy deployments require target ownership reconciliation') from None
            if (document.get('contractVersion') == '1.1' and
                    set(document) == {'contractVersion', 'runs', 'fenceSequence', 'targetLocks'}):
                locks.validate_registry(document)
                document['contractVersion'] = JOURNAL_VERSION
            if (set(document) != {'contractVersion', 'runs', 'fenceSequence', 'targetLocks'} or
                    document['contractVersion'] != JOURNAL_VERSION):
                raise StorageError('Deployment state is invalid')
            locks.validate_registry(document)
            return operation(document)
        return self.storage.atomic_update_json(self.path, {
            'contractVersion': JOURNAL_VERSION, 'runs': {}, 'fenceSequence': 0, 'targetLocks': {}}, apply)

    def _transaction(self, operation):
        return self._document_transaction(lambda document: operation(document['runs']))

    @staticmethod
    def _record(records, run_id, actor):
        user = _actor(actor, {'admin'})
        record = records.get(run_id)
        if record is None:
            raise ControllerError('Deployment run not found', 404)
        try:
            if (record['contractVersion'] != VERSION or record['id'] != run_id or
                    record['status'] not in STATES or type(record['stopRequested']) is not bool or
                    plans.validate_graph(record['graph'], record['intent']) or
                    set(record['steps']) != {s['id'] for s in record['graph']['steps']}):
                raise ValueError()
            for step in record['graph']['steps']:
                state = record['steps'][step['id']]
                if (state['status'] not in STATES - {'retired'} or state['inputSha256'] != step['input_sha256'] or
                        type(state['attempts']) is not list or len(state['attempts']) > MAX_ATTEMPTS or
                        (state['status'] == 'running' and type(state['attempt']) is not dict)):
                    raise ValueError()
                if state['status'] == 'verified':
                    evidence = state['evidence']
                    if (evidence['runId'] != run_id or evidence['stepId'] != step['id'] or
                            evidence['inputSha256'] != step['input_sha256'] or
                            not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', evidence['evidenceId']) or
                            any(record['steps'][dep]['status'] != 'verified' for dep in step['depends_on'])):
                        raise ValueError()
                elif state['evidence'] is not None:
                    raise ValueError()
            unfinished = [record['steps'][s['id']]['status'] for s in record['graph']['steps']
                          if record['steps'][s['id']]['status'] != 'verified']
            if record['status'] == 'verified':
                if unfinished or record['stopRequested']:
                    raise ValueError()
            elif record['status'] == 'stopped':
                if not record['stopRequested'] or 'running' in unfinished:
                    raise ValueError()
            elif record['status'] == 'retired':
                if not record['stopRequested'] or 'running' in unfinished:
                    raise ValueError()
            elif (not unfinished or unfinished[0] != record['status'] or
                    any(status != 'pending' for status in unfinished[1:]) or
                    (record['stopRequested'] and record['status'] not in {'running', 'uncertain'})):
                raise ValueError()
            recovery.validate_record(record)
            for sid in formation.FORMATION_STEPS | {'credentials', 'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'}:
                proof = record['steps'][sid]['evidence']
                if proof and 'formation' in proof:
                    formation.validate_evidence(formation.FormationEvidence(**proof['formation']),
                        record['intent'], record['graph'], expected_uuid=record.get('formedClusterUuid'))
                    if record.get('formedClusterUuid') != proof['formation']['cluster_uuid']:
                        raise ValueError()
            if record.get('formedClusterUuid') and not any(
                    s['evidence'] and 'formation' in s['evidence'] for s in record['steps'].values()):
                raise ValueError()
            credential_proof = record['steps']['credentials']['evidence']
            if credential_proof and 'credentials' in credential_proof:
                if 'formation' not in credential_proof:
                    raise ValueError()
                credentials.desired_refs(credential_proof['credentials'], record['intent'], record['graph'],
                                         run_id, record['formedClusterUuid'])
            core_proof = record['steps']['core_baseline']['evidence']
            if core_proof and 'core' in core_proof:
                if 'formation' not in core_proof:
                    raise ValueError()
                core.validate_evidence(core.from_summary(core_proof['core']), record['intent'], record['graph'],
                    run_id, record['formedClusterUuid'], credential_proof['credentials'])
            network_proof = record['steps']['network_baseline']['evidence']
            if network_proof and 'network' in network_proof:
                if 'formation' not in network_proof:
                    raise ValueError()
                network.validate_evidence(network.from_summary(network_proof['network']), record['intent'], record['graph'],
                    run_id, record['formedClusterUuid'], credential_proof['credentials'], core_proof['core'],
                    expected_network_ids=record['formedNetworkIds'])
            elif record.get('formedNetworkIds') is not None:
                raise ValueError()
            monitoring_proof = record['steps']['monitoring']['evidence']
            if monitoring_proof and 'monitoring' in monitoring_proof:
                if 'formation' not in monitoring_proof:
                    raise ValueError()
                monitoring.bind(record, monitoring.from_summary(monitoring_proof['monitoring']), None, None)
            security_proof = record['steps']['identity_security']['evidence']
            if security_proof and 'security' in security_proof:
                if 'formation' not in security_proof:
                    raise ValueError()
                security.bind(record, security.from_summary(security_proof['security']), None, None)
            certificate_proof = record['steps']['certificates']['evidence']
            if certificate_proof and 'certificates' in certificate_proof:
                if 'formation' not in certificate_proof:
                    raise ValueError()
                certificates.bind(record, certificates.from_summary(certificate_proof['certificates']), None, None)
            hardware_proof = record['steps']['hardware_oob']['evidence']
            if hardware_proof and 'hardware' in hardware_proof:
                if 'formation' not in hardware_proof or type(record.get('formedHardwareIds')) is not dict:
                    raise ValueError()
                hardware.validate_evidence(hardware.from_summary(hardware_proof['hardware']), record['intent'], record['graph'],
                    run_id, record['formedClusterUuid'], credential_proof['credentials'], core_proof['core'],
                    network_proof['network'], monitoring_proof['monitoring'], security_proof['security'],
                    certificate_proof['certificates'], expected_ids=record['formedHardwareIds'])
            elif 'formedHardwareIds' in record:
                raise ValueError()
            registration_proof = record['steps']['pc_registration']['evidence']
            if registration_proof and 'registration' in registration_proof:
                if 'formation' not in registration_proof:
                    raise ValueError()
                registration.bind(record, registration.from_summary(registration_proof['registration']), None, None)
            lifecycle_proof = record['steps']['lifecycle_readiness']['evidence']
            if lifecycle_proof and 'lifecycle' in lifecycle_proof:
                if 'formation' not in lifecycle_proof:
                    raise ValueError()
                lifecycle.bind(record, lifecycle.from_summary(lifecycle_proof['lifecycle']), None, None)
            workload_proof = record['steps']['workload_standards']['evidence']
            if workload_proof and 'workload' in workload_proof:
                if 'formation' not in workload_proof:
                    raise ValueError()
                workload.bind(record, workload.from_summary(workload_proof['workload']), None, None)
        except (TypeError, KeyError, ValueError):
            raise StorageError('Deployment run state is invalid') from None
        if record['requestedBy'] != user:
            raise ControllerError('Deployment run belongs to another administrator', 403)
        return record

    def _event(self, record, action, actor, **metadata):
        record['events'].append({'action': action, 'actor': actor['username'], 'at': self._now(), **metadata})
        record['updatedAt'] = self._now()

    def create(self, approval_id, run_id, intent, graph, actor):
        """Adopt a previously claimed B04 run. Repeated create is idempotent."""
        intent, graph, actor = deepcopy(intent), deepcopy(graph), deepcopy(actor)
        if any(type(value) is not str or not 1 <= len(value) <= 128 for value in (approval_id, run_id)):
            raise ControllerError('Approval and run IDs must be bounded strings', 400)
        approval = self.approvals.check_run(approval_id, intent, graph, run_id, actor)
        # Equivalent registry ordering must adopt the same frozen snapshot.
        intent, graph = deepcopy(approval['intent']), deepcopy(approval['graph'])

        def create(records):
            if run_id in records:
                record = self._record(records, run_id, actor)
                if record['approvalId'] != approval_id or record['graph'] != graph or record['intent'] != intent:
                    raise ControllerError('Existing deployment run has different inputs')
                return record
            if len(records) >= MAX_RUNS:
                raise ControllerError('Deployment state at capacity; retention review required')
            now = self._now()
            record = {'contractVersion': VERSION, 'id': run_id, 'approvalId': approval_id,
                      'requestedBy': actor['username'], 'createdAt': now, 'updatedAt': now,
                      'status': 'pending', 'stopRequested': False, 'intent': intent, 'graph': graph,
                      'targetFence': None,
                      'steps': {s['id']: {'status': 'pending', 'inputSha256': s['input_sha256'],
                                'attempt': None, 'attempts': [], 'receiptId': None,
                                'handlerResult': None, 'evidence': None, 'reason': None}
                                for s in graph['steps']}, 'events': []}
            self._event(record, 'created', actor)
            records[run_id] = record
            return record
        return self._transaction(create)

    def get(self, run_id, actor):
        return self._transaction(lambda records: self._record(records, run_id, actor))

    def _approval(self, record, actor):
        return self.approvals.check_run(record['approvalId'], record['intent'], record['graph'], record['id'], actor)

    def advance(self, run_id, actor, *, confirmation=''):
        """Perform at most one step; never infer completion from handler success."""
        actor = deepcopy(actor)
        self._approval(self.get(run_id, actor), actor)

        def reserve(document):
            records = document['runs']
            record = self._record(records, run_id, actor)
            if record['status'] != 'pending' or record['stopRequested']:
                raise ControllerError('Deployment is not ready to advance')
            step = next((s for s in record['graph']['steps']
                         if record['steps'][s['id']]['status'] != 'verified'), None)
            if step is None:
                raise ControllerError('Deployment has no pending steps')
            if any(record['steps'][dep]['status'] != 'verified' for dep in step['depends_on']):
                raise ControllerError('Verified predecessor state is required')
            if step['id'] not in {'preflight', 'create_cluster', 'verify_formation', 'credentials', 'core_baseline',
                    'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob',
                    'pc_registration', 'lifecycle_readiness', 'workload_standards'} and not (
                    record['steps']['workload_standards']['evidence'] and 'workload' in record['steps']['workload_standards']['evidence']):
                raise ControllerError('Verified workload standards evidence is required')
            if step['id'] not in {'preflight', 'create_cluster', 'verify_formation'} and not record.get('formedClusterUuid'):
                raise ControllerError('Independent cluster identity must be reconciled before post-deployment')
            if step['id'] not in {'preflight', 'create_cluster', 'verify_formation', 'credentials'} and not (
                    record['steps']['credentials']['evidence'] and
                    'credentials' in record['steps']['credentials']['evidence']):
                raise ControllerError('Verified credential lifecycle evidence is required')
            if step['id'] not in {'preflight', 'create_cluster', 'verify_formation', 'credentials', 'core_baseline'} and not (
                    record['steps']['core_baseline']['evidence'] and 'core' in record['steps']['core_baseline']['evidence']):
                raise ControllerError('Verified core baseline evidence is required')
            if step['id'] not in {'preflight', 'create_cluster', 'verify_formation', 'credentials', 'core_baseline', 'network_baseline'} and not (
                    record['steps']['network_baseline']['evidence'] and 'network' in record['steps']['network_baseline']['evidence']):
                raise ControllerError('Verified network baseline evidence is required')
            if step['id'] not in {'preflight', 'create_cluster', 'verify_formation', 'credentials', 'core_baseline', 'network_baseline', 'monitoring'} and not (
                    record['steps']['monitoring']['evidence'] and 'monitoring' in record['steps']['monitoring']['evidence']):
                raise ControllerError('Verified monitoring baseline evidence is required')
            if step['id'] not in {'preflight', 'create_cluster', 'verify_formation', 'credentials', 'core_baseline', 'network_baseline', 'monitoring', 'identity_security'} and not (
                    record['steps']['identity_security']['evidence'] and 'security' in record['steps']['identity_security']['evidence']):
                raise ControllerError('Verified identity/security baseline evidence is required')
            if step['id'] not in {'preflight', 'create_cluster', 'verify_formation', 'credentials', 'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates'} and not (
                    record['steps']['certificates']['evidence'] and 'certificates' in record['steps']['certificates']['evidence']):
                raise ControllerError('Verified certificate baseline evidence is required')
            if step['id'] not in {'preflight', 'create_cluster', 'verify_formation', 'credentials', 'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob'} and not (
                    record['steps']['hardware_oob']['evidence'] and 'hardware' in record['steps']['hardware_oob']['evidence']):
                raise ControllerError('Verified hardware/OOB baseline evidence is required')
            if step['id'] not in {'preflight', 'create_cluster', 'verify_formation', 'credentials', 'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration'} and not (
                    record['steps']['pc_registration']['evidence'] and 'registration' in record['steps']['pc_registration']['evidence']):
                raise ControllerError('Verified PC registration evidence is required')
            if step['id'] not in {'preflight', 'create_cluster', 'verify_formation', 'credentials', 'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness'} and not (
                    record['steps']['lifecycle_readiness']['evidence'] and 'lifecycle' in record['steps']['lifecycle_readiness']['evidence']):
                raise ControllerError('Verified lifecycle readiness evidence is required')
            state = record['steps'][step['id']]
            if state['status'] != 'pending' or state['attempt'] is not None:
                raise ControllerError('Step has an existing attempt; reconcile before retry')
            if len(state['attempts']) >= MAX_ATTEMPTS:
                raise ControllerError('Step attempt limit reached; review required')
            fence = locks.acquire(document, record)
            attempt = {'id': str(uuid.uuid4()), 'workerId': self.worker_id, 'startedAt': self._now(),
                       'targetFence': fence}
            state.update(status='running', attempt=attempt)
            state['attempts'].append(deepcopy(attempt))
            record['status'] = 'running'
            self._event(record, 'step_reserved', actor, stepId=step['id'], attemptId=attempt['id'])
            return record, step, attempt

        record, step, attempt = self._document_transaction(reserve)
        step_id = step['id']
        effect_started = False
        receipt_id = None
        outcome, reason, evidence, handler_result = 'blocked', 'unsupported_step', None, None
        try:
            if step['applicability'] != 'required':
                raise ControllerError('Excluded controls require a separate acceptance mechanism')
            executable = step_id in {'create_cluster', 'credentials', 'lifecycle_readiness', 'workload_standards'} or step_id in POST_BINDINGS
            if not executable and step_id not in CONTROL_STEPS:
                raise ControllerError('Step implementation is not installed')
            if self.verifier is None or (executable and self.dispatcher_factory is None):
                raise ControllerError('Trusted deployment providers are not installed')
            approval = self._approval(record, actor)
            receipt = approval['stepClaims'].get(step_id)
            # Safe adoption only of an unused exact B04 reservation. If the
            # process dies between ledgers, the running attempt stays uncertain.
            if receipt is None:
                receipt = self.approvals.step_claim(record['approvalId'], record['intent'], record['graph'],
                    run_id, step_id, step['input_sha256'], actor)
            if 'dispatch' in receipt:
                raise ControllerError('Existing dispatch attempt requires reconciliation')
            receipt_id = receipt['id']

            def attach(document):
                current = self._current(document, run_id, step_id, attempt['id'], actor)
                current['steps'][step_id]['receiptId'] = receipt_id
                return current
            self._document_transaction(attach)
            self._approval(record, actor)
            def check_ownership():
                self._document_transaction(lambda document: self._current(document, run_id, step_id, attempt['id'], actor))

            def check_mutation():
                self._approval(self.get(run_id, actor), actor)
                def check(document):
                    current = self._current(document, run_id, step_id, attempt['id'], actor)
                    if current['stopRequested']:
                        raise ControllerError('Deployment stop was requested')
                self._document_transaction(check)

            fence = locks.ExecutionFence(run_id, record['graph']['plan_id'],
                attempt['targetFence']['generation'], tuple(attempt['targetFence']['resources']),
                check_ownership, check_mutation)
            if executable:
                dispatcher = self.dispatcher_factory(run_id, actor)
                if not isinstance(dispatcher, DeploymentDispatcher):
                    raise ControllerError('Typed deployment dispatcher is required')
                # A blocked runtime is safe only if its B04 dispatch receipt
                # remains unspent. Any spent attempt is uncertain on error.
                def check_attempt():
                    def check(document):
                        current = self._current(document, run_id, step_id, attempt['id'], actor)
                        if current['stopRequested']:
                            raise ControllerError('Deployment stop was requested')
                    self._document_transaction(check)

                result = dispatcher.dispatch(record['approvalId'], run_id, step_id, receipt_id,
                    record['intent'], record['graph'], actor, confirmation=confirmation,
                    before_dispatch=check_attempt, fence=fence,
                    cluster_uuid=record.get('formedClusterUuid'),
                    credential_evidence=(record['steps']['credentials']['evidence'] or {}).get('credentials'),
                    core_evidence=(record['steps']['core_baseline']['evidence'] or {}).get('core'),
                    network_evidence=(record['steps']['network_baseline']['evidence'] or {}).get('network'),
                    monitoring_evidence=(record['steps']['monitoring']['evidence'] or {}).get('monitoring'),
                    security_evidence=(record['steps']['identity_security']['evidence'] or {}).get('security'),
                    certificate_evidence=(record['steps']['certificates']['evidence'] or {}).get('certificates'),
                    hardware_evidence=(record['steps']['hardware_oob']['evidence'] or {}).get('hardware'),
                    registration_evidence=(record['steps']['pc_registration']['evidence'] or {}).get('registration'),
                    lifecycle_evidence=(record['steps']['lifecycle_readiness']['evidence'] or {}).get('lifecycle'))
                effect_started = True
                admission = self._approval(record, actor)['stepClaims'].get(step_id, {})
                if admission.get('id') != receipt_id or 'dispatch' not in admission:
                    raise ControllerError('Typed dispatch consumption was not recorded')
                if type(result) is not dict or result.get('status') != 'success':
                    raise ControllerError('Handler did not report success; reconcile target state')
                handler_result = {'status': 'success'}
            # Verification is separate even when the legacy job reports success.
            fence.check()
            result = self.verifier.verify(deepcopy(record['intent']), deepcopy(record['graph']), run_id, step_id)
            fence.check()
            if (type(result) is not Verification or result.run_id != run_id or result.step_id != step_id or
                    result.input_sha256 != step['input_sha256'] or
                    not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', result.evidence_id)):
                raise ControllerError('Independent verification is invalid')
            self._approval(record, actor)
            evidence = {'runId': run_id, 'stepId': step_id, 'inputSha256': step['input_sha256'],
                        'evidenceId': result.evidence_id, 'verifiedAt': self._now()}
            if step_id in formation.FORMATION_STEPS | {'credentials', 'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'}:
                evidence['formation'] = formation.validate_evidence(result.formation,
                    record['intent'], record['graph'], self.clock(), record.get('formedClusterUuid'))
                if recovery._instant(result.formation.observed_at) < recovery._instant(attempt['startedAt']):
                    raise ControllerError('Formation proof predates the reserved attempt')
            elif result.formation is not None:
                raise ControllerError('Formation evidence is outside its step scope')
            if step_id == 'credentials':
                evidence['credentials'] = credentials.validate_evidence(result.credentials,
                    record['intent'], record['graph'], run_id, record['formedClusterUuid'],
                    self.clock(), attempt['startedAt'])
            elif result.credentials is not None:
                raise ControllerError('Credential evidence is outside its step scope')
            if step_id == 'core_baseline':
                evidence['core'] = core.validate_evidence(result.core, record['intent'], record['graph'], run_id,
                    record['formedClusterUuid'], record['steps']['credentials']['evidence']['credentials'],
                    self.clock(), attempt['startedAt'])
            elif result.core is not None:
                raise ControllerError('Core evidence is outside its step scope')
            if step_id == 'network_baseline':
                evidence['network'] = network.validate_evidence(result.network, record['intent'], record['graph'], run_id,
                    record['formedClusterUuid'], record['steps']['credentials']['evidence']['credentials'],
                    record['steps']['core_baseline']['evidence']['core'], self.clock(), attempt['startedAt'], record.get('formedNetworkIds'))
            elif result.network is not None:
                raise ControllerError('Network evidence is outside its step scope')
            if step_id == 'monitoring':
                evidence['monitoring'] = monitoring.bind(record, result.monitoring, self.clock(), attempt['startedAt'])
            elif result.monitoring is not None:
                raise ControllerError('Monitoring evidence is outside its step scope')
            if step_id == 'identity_security':
                evidence['security'] = security.bind(record, result.security, self.clock(), attempt['startedAt'])
            elif result.security is not None:
                raise ControllerError('Identity/security evidence is outside its step scope')
            if step_id == 'certificates':
                evidence['certificates'] = certificates.bind(record, result.certificates, self.clock(), attempt['startedAt'])
            elif result.certificates is not None:
                raise ControllerError('Certificate evidence is outside its step scope')
            if step_id == 'hardware_oob':
                evidence['hardware'] = hardware.bind(record, result.hardware, self.clock(), attempt['startedAt'])
            elif result.hardware is not None:
                raise ControllerError('Hardware evidence is outside its step scope')
            if step_id == 'pc_registration':
                evidence['registration'] = registration.bind(record, result.registration, self.clock(), attempt['startedAt'])
            elif result.registration is not None:
                raise ControllerError('Registration evidence is outside its step scope')
            if step_id == 'lifecycle_readiness':
                evidence['lifecycle'] = lifecycle.bind(record, result.lifecycle, self.clock(), attempt['startedAt'])
            elif result.lifecycle is not None:
                raise ControllerError('Lifecycle evidence is outside its step scope')
            if step_id == 'workload_standards':
                evidence['workload'] = workload.bind(record, result.workload, self.clock(), attempt['startedAt'])
            elif result.workload is not None:
                raise ControllerError('Workload evidence is outside its step scope')
            outcome, reason = 'verified', None
        except Exception:
            # Use a conservative outcome if approval/storage inspection fails.
            # Never persist provider exception strings, secrets or YAML excerpts.
            evidence = None
            try:
                approval = self.approvals.get(record['approvalId'], actor)
                spent = 'dispatch' in approval['stepClaims'].get(step_id, {})
                outcome = 'uncertain' if effect_started or spent else 'blocked'
            except Exception:
                outcome = 'uncertain'
            reason = 'reconciliation_required' if outcome == 'uncertain' else 'admission_or_verification_blocked'

        def finish(document):
            current = self._current(document, run_id, step_id, attempt['id'], actor)
            if outcome == 'verified' and step_id in formation.FORMATION_STEPS | {'credentials', 'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'}:
                evidence['formation'] = formation.bind(current, result.formation, self.clock())
            if outcome == 'verified' and step_id == 'credentials':
                evidence['credentials'] = credentials.validate_evidence(result.credentials,
                    current['intent'], current['graph'], run_id, current['formedClusterUuid'],
                    self.clock(), attempt['startedAt'])
            if outcome == 'verified' and step_id == 'core_baseline':
                evidence['core'] = core.validate_evidence(result.core, current['intent'], current['graph'], run_id,
                    current['formedClusterUuid'], current['steps']['credentials']['evidence']['credentials'],
                    self.clock(), attempt['startedAt'])
            if outcome == 'verified' and step_id == 'network_baseline':
                evidence['network'] = network.bind(current, result.network, self.clock(), attempt['startedAt'])
            if outcome == 'verified' and step_id == 'monitoring':
                evidence['monitoring'] = monitoring.bind(current, result.monitoring, self.clock(), attempt['startedAt'])
            if outcome == 'verified' and step_id == 'identity_security':
                evidence['security'] = security.bind(current, result.security, self.clock(), attempt['startedAt'])
            if outcome == 'verified' and step_id == 'certificates':
                evidence['certificates'] = certificates.bind(current, result.certificates, self.clock(), attempt['startedAt'])
            if outcome == 'verified' and step_id == 'hardware_oob':
                evidence['hardware'] = hardware.bind(current, result.hardware, self.clock(), attempt['startedAt'])
            if outcome == 'verified' and step_id == 'pc_registration':
                evidence['registration'] = registration.bind(current, result.registration, self.clock(), attempt['startedAt'])
            if outcome == 'verified' and step_id == 'lifecycle_readiness':
                evidence['lifecycle'] = lifecycle.bind(current, result.lifecycle, self.clock(), attempt['startedAt'])
            if outcome == 'verified' and step_id == 'workload_standards':
                evidence['workload'] = workload.bind(current, result.workload, self.clock(), attempt['startedAt'])
            current['steps'][step_id].update(status=outcome, evidence=evidence, reason=reason,
                                            handlerResult=handler_result)
            if current['stopRequested']:
                current['status'] = 'uncertain' if outcome == 'uncertain' else 'stopped'
            elif outcome == 'verified':
                current['status'] = ('verified' if all(s['status'] == 'verified'
                                     for s in current['steps'].values()) else 'pending')
            else:
                current['status'] = outcome
            if outcome == 'uncertain':
                locks.quarantine(document, current)
            elif current['status'] == 'verified':
                locks.release_verified(document, current)
            self._event(current, f'step_{outcome}', actor, stepId=step_id, attemptId=attempt['id'])
            return current
        return self._document_transaction(finish)

    def retry_blocked(self, run_id, actor):
        """Explicit retry of admission/read-only failure; never reset spent work."""
        record = self.get(run_id, actor)
        approval = self._approval(record, actor)

        def retry(document):
            current = self._record(document['runs'], run_id, actor)
            blocked = [(sid, s) for sid, s in current['steps'].items() if s['status'] == 'blocked']
            if current['status'] != 'blocked' or current['stopRequested'] or len(blocked) != 1:
                raise ControllerError('Deployment has no retryable blocked step')
            sid, state = blocked[0]
            if 'dispatch' in approval['stepClaims'].get(sid, {}):
                raise ControllerError('Spent dispatch cannot be retried')
            locks.assert_owned(document, current)
            state.update(status='pending', attempt=None, reason=None)
            current['status'] = 'pending'
            self._event(current, 'blocked_step_retried', actor, stepId=sid)
            return current
        return self._document_transaction(retry)

    def _current(self, document, run_id, step_id, attempt_id, actor):
        record = self._record(document['runs'], run_id, actor)
        state = record['steps'][step_id]
        if (state['status'] != 'running' or not state['attempt'] or
                state['attempt']['id'] != attempt_id or state['attempt']['workerId'] != self.worker_id):
            raise ControllerError('Attempt ownership changed; stale completion rejected')
        if type(state['attempt'].get('targetFence')) is not dict:
            raise locks.FenceError('Attempt is not bound to a target fence')
        locks.assert_owned(document, record, state['attempt'].get('targetFence'))
        return record

    def stop(self, run_id, actor):
        """Persist stop intent; do not pretend to abort a remote mutation."""
        def stop(records):
            record = self._record(records, run_id, actor)
            if record['status'] in {'verified', 'retired'}:
                raise ControllerError('Completed deployment cannot be stopped')
            if record['stopRequested']:
                history = record.get('reconciliations', [])
                if history and history[-1]['status'] == 'inspecting':
                    history[-1]['status'] = 'superseded'
                    self._event(record, 'stop_requested', actor)
                return record
            record['stopRequested'] = True
            if record['status'] not in {'running', 'uncertain'}:
                record['status'] = 'stopped'
            self._event(record, 'stop_requested', actor)
            return record
        return self._transaction(stop)

    def mark_interrupted(self, run_id, attempt_id, actor):
        """Internal recovery after the owning worker has been confirmed dead.

        Never called automatically by another worker's startup; target fencing
        and remote reconciliation remain separate work. No retry/reset method.
        """
        def recover(document):
            record = self._record(document['runs'], run_id, actor)
            running = [(sid, state) for sid, state in record['steps'].items() if state['status'] == 'running']
            if len(running) != 1 or running[0][1]['attempt']['id'] != attempt_id:
                raise ControllerError('Interrupted attempt does not match')
            step_id, state = running[0]
            # Legacy running attempts may already have been quarantined during
            # journal upgrade. Never clear or reacquire their reservation.
            if not any(lock['runId'] == run_id and lock['status'] == 'quarantined'
                       for lock in document['targetLocks'].values()):
                locks.quarantine(document, record)
            state.update(status='uncertain', reason='interrupted_attempt_requires_reconciliation')
            record['status'] = 'uncertain'
            self._event(record, 'attempt_interrupted', actor, stepId=step_id, attemptId=attempt_id)
            return record
        return self._document_transaction(recover)

    def reconcile(self, run_id, actor, *, action='resume'):
        """Explicit B08 recovery under trusted read-only evidence/exclusion."""
        return recovery.RecoveryCoordinator(self, self.reconciler).reconcile(run_id, actor, action)
