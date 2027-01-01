"""B08 read-only, trusted recovery evidence; no installed live provider or API.

Quarantined ownership is held while a provider proves quiescence. Every commit
compares the exact challenge/snapshot/fence; stale probes cannot release locks.
"""
from __future__ import annotations

from contextlib import AbstractContextManager
from copy import deepcopy
from dataclasses import asdict, dataclass
from datetime import timedelta
import hashlib
import json
import re
from typing import Protocol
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
from deployment_approvals import _instant, _iso
from deployment_dispatch import POST_BINDINGS

MAX_RECOVERIES = 20
MAX_EVIDENCE_AGE = timedelta(minutes=5)
RECOVERABLE_STEPS = {'preflight', 'create_cluster', 'verify_formation', 'credentials', 'lifecycle_readiness', 'workload_standards', 'acceptance', 'handoff', *POST_BINDINGS}


class RecoveryError(ValueError):
    def __init__(self, message, status=409):
        self.status = status
        super().__init__(message)


@dataclass(frozen=True)
class RecoveryRequest:
    id: str
    action: str
    run_id: str
    plan_id: str
    scope_sha256: str
    resources: tuple[str, ...]
    fence_generation: int
    snapshot_sha256: str
    started_at: str
    step_id: str | None
    input_sha256: str | None
    attempt_id: str | None


@dataclass(frozen=True)
class StepReadback:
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


@dataclass(frozen=True)
class RecoveryEvidence:
    request: RecoveryRequest
    evidence_id: str
    observed_at: str
    workers_stopped: bool
    subprocesses_stopped: bool
    remote_operations_stopped: bool
    scope_verified: bool
    state_known: bool
    inputs_verified: bool
    safe_to_release: bool
    outcome: str  # verified | not_started | incomplete
    verified_steps: tuple[StepReadback, ...]


class ReconciliationLease(Protocol):
    evidence: RecoveryEvidence

    def check(self) -> None:
        """Recheck continuous quiescence/exclusion through journal commit."""
        ...


class DeploymentReconciler(Protocol):
    def inspect(self, request: RecoveryRequest, record: dict) -> AbstractContextManager[ReconciliationLease]:
        """Read-only trusted inspection, never supplied by HTTP or stored JSON.

        Prove ALL old workers, child processes and remote operations stopped;
        missing/unreachable endpoints are not proof. Hold exclusion against
        their reactivation through commit. Verify actual target identities and
        known stable state across the full scope. Resume additionally requires
        real artifact bytes/revisions/runtime context and independent read-back
        of every previously verified step plus the recovered step if completed.
        Probe implementations must not initiate mutations, abort jobs or
        change credentials. Concurrent probes are read-only and CAS-fenced.
        """
        ...


def snapshot_digest(record):
    snapshot = {key: value for key, value in record.items() if key != 'reconciliations'}
    return hashlib.sha256(plans.canonical_json(snapshot).encode('utf-8')).hexdigest()


def request_record(request):
    return json.loads(plans.canonical_json(asdict(request)))


def valid_reference(value):
    return type(value) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', value) is not None


def validate_record(record):
    history = record.get('reconciliations', [])
    if type(history) is not list or len(history) > MAX_RECOVERIES:
        raise RecoveryError('Recovery history is invalid')
    ids = set()
    for entry in history:
        request = entry['request']
        if (entry['status'] not in {'inspecting', 'blocked', 'superseded', 'applied'} or
                request['id'] in ids or request['action'] not in {'resume', 'release'} or
                request['run_id'] != record['id'] or request['plan_id'] != record['graph']['plan_id'] or
                request['scope_sha256'] != record['graph']['target_scope_sha256'] or
                request['resources'] != locks.resources_for(record['intent'], record['graph'])):
            raise RecoveryError('Recovery history is invalid')
        ids.add(request['id'])
    if record['status'] == 'retired':
        evidence = record['retirementEvidence']
        if (not history or history[-1]['status'] != 'applied' or history[-1]['request']['action'] != 'release' or
                evidence['runId'] != record['id'] or evidence['planId'] != record['graph']['plan_id'] or
                evidence['scopeSha256'] != record['graph']['target_scope_sha256'] or
                evidence['challengeId'] != history[-1]['request']['id'] or
                evidence['evidenceId'] != history[-1]['evidence']['evidenceId'] or
                not valid_reference(evidence['evidenceId']) or not record.get('targetFenceReleased')):
            raise RecoveryError('Retirement requires bound recovery evidence')


def validate_evidence(proof, request, record, now):
    if type(proof) is not RecoveryEvidence or type(proof.request) is not RecoveryRequest or proof.request != request:
        raise RecoveryError('Recovery evidence is outside the reserved scope')
    observed = _instant(proof.observed_at)
    if not _instant(request.started_at) <= observed <= now or now - observed > MAX_EVIDENCE_AGE:
        raise RecoveryError('Recovery evidence is stale or outside its observation window')
    if (not valid_reference(proof.evidence_id) or proof.outcome not in {'verified', 'not_started', 'incomplete'} or
            any(value is not True for value in (proof.workers_stopped, proof.subprocesses_stopped,
                    proof.remote_operations_stopped, proof.scope_verified, proof.state_known))):
        raise RecoveryError('Complete trusted quiescence and target evidence is required')
    if request.action == 'release':
        if proof.safe_to_release is not True or type(proof.verified_steps) is not tuple or proof.verified_steps:
            raise RecoveryError('Target release is not proven safe')
        return
    if proof.inputs_verified is not True or proof.outcome == 'incomplete':
        raise RecoveryError('Resume inputs or step completion are not proven')
    required = {s['id']: s['input_sha256'] for s in record['graph']['steps']
                if record['steps'][s['id']]['status'] == 'verified'}
    if request.step_id and proof.outcome == 'verified':
        required[request.step_id] = request.input_sha256
    if type(proof.verified_steps) is not tuple or len(proof.verified_steps) != len(required):
        raise RecoveryError('Independent read-back of all required steps is required')
    seen = set()
    for step in proof.verified_steps:
        if (type(step) is not StepReadback or step.step_id in seen or
                required.get(step.step_id) != step.input_sha256 or not valid_reference(step.evidence_id)):
            raise RecoveryError('Independent step evidence does not match the frozen plan')
        if step.step_id in formation.FORMATION_STEPS | {'credentials', 'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'}:
            formation.validate_evidence(step.formation, record['intent'], record['graph'], now,
                                        record.get('formedClusterUuid'))
            if _instant(step.formation.observed_at) < _instant(request.started_at):
                raise RecoveryError('Formation proof predates the recovery challenge')
        elif step.formation is not None:
            raise RecoveryError('Formation evidence is outside its step scope')
        if step.step_id == 'credentials':
            credentials.validate_evidence(step.credentials, record['intent'], record['graph'], record['id'],
                                          record['formedClusterUuid'], now, request.started_at)
        elif step.credentials is not None:
            raise RecoveryError('Credential evidence is outside its step scope')
        if step.step_id == 'core_baseline':
            core.validate_evidence(step.core, record['intent'], record['graph'], record['id'],
                record['formedClusterUuid'], record['steps']['credentials']['evidence']['credentials'], now, request.started_at)
        elif step.core is not None:
            raise RecoveryError('Core evidence is outside its step scope')
        if step.step_id == 'network_baseline':
            network.validate_evidence(step.network, record['intent'], record['graph'], record['id'], record['formedClusterUuid'],
                record['steps']['credentials']['evidence']['credentials'], record['steps']['core_baseline']['evidence']['core'], now,
                request.started_at, record.get('formedNetworkIds'))
        elif step.network is not None:
            raise RecoveryError('Network evidence is outside its step scope')
        if step.step_id == 'monitoring':
            monitoring.bind(record, step.monitoring, now, request.started_at)
        elif step.monitoring is not None:
            raise RecoveryError('Monitoring evidence is outside its step scope')
        if step.step_id == 'identity_security':
            security.bind(record, step.security, now, request.started_at)
        elif step.security is not None:
            raise RecoveryError('Identity/security evidence is outside its step scope')
        if step.step_id == 'certificates':
            certificates.bind(record, step.certificates, now, request.started_at)
        elif step.certificates is not None:
            raise RecoveryError('Certificate evidence is outside its step scope')
        if step.step_id == 'hardware_oob':
            hardware.bind(record, step.hardware, now, request.started_at)
        elif step.hardware is not None:
            raise RecoveryError('Hardware evidence is outside its step scope')
        if step.step_id == 'pc_registration':
            registration.validate_evidence(step.registration, record['intent'], record['graph'], record['id'],
                record['formedClusterUuid'], *(record['steps'][sid]['evidence'][key] for sid, key in registration.DEPENDENCIES),
                now=now, since=request.started_at, challenge_id=request.id)
        elif step.registration is not None:
            raise RecoveryError('Registration evidence is outside its step scope')
        if step.step_id == 'lifecycle_readiness':
            lifecycle.validate_evidence(step.lifecycle, record['intent'], record['graph'], record['id'],
                record['formedClusterUuid'], *(record['steps'][sid]['evidence'][key] for sid, key in lifecycle.DEPENDENCIES),
                now=now, since=request.started_at, challenge_id=request.id)
        elif step.lifecycle is not None:
            raise RecoveryError('Lifecycle evidence is outside its step scope')
        if step.step_id == 'workload_standards':
            workload.validate_evidence(step.workload, record['intent'], record['graph'], record['id'],
                record['formedClusterUuid'], *(record['steps'][sid]['evidence'][key] for sid, key in workload.DEPENDENCIES),
                now=now, since=request.started_at, challenge_id=request.id)
        elif step.workload is not None:
            raise RecoveryError('Workload evidence is outside its step scope')
        seen.add(step.step_id)
    cluster_ids = {s.formation.cluster_uuid for s in proof.verified_steps if s.formation is not None}
    if len(cluster_ids) > 1:
        raise RecoveryError('Formation observations disagree on cluster identity')


def reservation_for(approval, request, record):
    """Fail closed on missing/changed authority; never repair spent history."""
    selected = [s for s in record['graph']['steps'] if record['steps'][s['id']]['status'] == 'verified' or
                s['id'] == request.step_id]
    for step in selected:
        state = record['steps'][step['id']]
        receipt = approval['stepClaims'].get(step['id'])
        if receipt is None:
            if state['receiptId'] is not None or state['status'] == 'verified':
                raise RecoveryError('Recorded step authority is missing; recovery cannot repair it')
            continue
        if (type(receipt) is not dict or receipt.get('approvalId') != record['approvalId'] or
                receipt.get('runId') != record['id'] or receipt.get('stepId') != step['id'] or
                receipt.get('inputSha256') != step['input_sha256'] or
                receipt.get('claimedBy') != record['requestedBy'] or not valid_reference(receipt.get('id')) or
                (state['receiptId'] is not None and state['receiptId'] != receipt['id'])):
            raise RecoveryError('Step authority does not match the recovery snapshot')
    return approval['stepClaims'].get(request.step_id) if request.step_id else None


class RecoveryCoordinator:
    def __init__(self, controller, provider):
        self.controller = controller
        self.provider = provider

    def _binding(self, record, actor, action):
        c = self.controller
        if action == 'resume':
            return c._approval(record, actor)
        return c.approvals.check_run_binding(record['approvalId'], record['intent'], record['graph'], record['id'], actor)

    def reconcile(self, run_id, actor, action):
        c, actor = self.controller, deepcopy(actor)
        if type(action) is not str or action not in {'resume', 'release'}:
            raise RecoveryError('Recovery action must be resume or release', 400)
        initial = c.get(run_id, actor)
        self._binding(initial, actor, action)
        if self.provider is None:
            raise RecoveryError('Trusted reconciliation provider is not installed', 503)

        def prepare(document):
            record = c._record(document['runs'], run_id, actor)
            if (record['status'] not in {'running', 'uncertain', 'blocked', 'stopped', 'failed'} or
                    record.get('targetFence') is None or record.get('targetFenceReleased')):
                raise RecoveryError('Deployment has no retained recovery target set')
            history = record.setdefault('reconciliations', [])
            if len(history) >= MAX_RECOVERIES:
                raise RecoveryError('Recovery attempt limit reached; review required')
            if history and history[-1]['status'] == 'inspecting':
                history[-1]['status'] = 'superseded'
            # Invalidate old cooperative callbacks before read-only inspection.
            if not record.get('targetFenceQuarantined'):
                locks.quarantine(document, record)
            owner = locks.quarantined_owner(document, record)
            step = next((s for s in record['graph']['steps'] if record['steps'][s['id']]['status'] != 'verified'), None)
            if action == 'resume' and step and (step['id'] not in RECOVERABLE_STEPS or step['applicability'] != 'required'):
                raise RecoveryError('Unsupported or excluded controls cannot be resumed by generic recovery')
            state = record['steps'][step['id']] if step else None
            if state and state['status'] == 'running':
                state.update(status='uncertain', reason='reconciliation_in_progress')
                record['status'] = 'uncertain'
            c._event(record, 'reconciliation_started', actor, actionName=action)
            request = RecoveryRequest(str(uuid.uuid4()), action, run_id, record['graph']['plan_id'],
                record['graph']['target_scope_sha256'], tuple(owner['resources']), owner['generation'],
                snapshot_digest(record), c._now(), step['id'] if step else None,
                step['input_sha256'] if step else None,
                state['attempt']['id'] if state and state['attempt'] else None)
            history.append({'request': request_record(request), 'status': 'inspecting', 'evidence': None})
            return request, record
        request, snapshot = c._document_transaction(prepare)
        try:
            with self.provider.inspect(request, deepcopy(snapshot)) as lease:
                proof = lease.evidence
                validate_evidence(proof, request, snapshot, _instant(c._now()))
                if lease.check() is not None:
                    raise RecoveryError('Reconciliation lease did not confirm exclusion')
                approval = self._binding(snapshot, actor, action)
                receipt = reservation_for(approval, request, snapshot) if action == 'resume' else None
                if action == 'resume' and request.step_id:
                    if proof.outcome == 'not_started' and receipt and 'dispatch' in receipt:
                        raise RecoveryError('Consumed dispatch cannot be retried; retire and obtain fresh approval')
                    if proof.outcome == 'verified' and receipt is None:
                        receipt = c.approvals.step_claim(snapshot['approvalId'], snapshot['intent'], snapshot['graph'],
                            run_id, request.step_id, request.input_sha256, actor)
                if lease.check() is not None:
                    raise RecoveryError('Reconciliation lease did not confirm exclusion')

                def commit(document):
                    record = c._record(document['runs'], run_id, actor)
                    latest = record['reconciliations'][-1]
                    if (latest['status'] != 'inspecting' or latest['request'] != request_record(request) or
                            snapshot_digest(record) != request.snapshot_sha256 or
                            locks.quarantined_owner(document, record)['generation'] != request.fence_generation):
                        raise RecoveryError('Recovery snapshot or ownership changed; stale decision rejected')
                    approval = self._binding(record, actor, action)
                    validate_evidence(proof, request, record, _instant(c._now()))
                    if action == 'resume':
                        current_receipt = reservation_for(approval, request, record)
                        if receipt is not None and (current_receipt is None or current_receipt['id'] != receipt['id']):
                            raise RecoveryError('Step authority changed during recovery')
                    if any(entry.get('evidence', {}).get('evidenceId') == proof.evidence_id
                           for entry in record['reconciliations'][:-1] if entry.get('evidence')):
                        raise RecoveryError('Recovery evidence reference has already been consumed')
                    observed_at = _iso(_instant(proof.observed_at))
                    summary = {'evidenceId': proof.evidence_id, 'observedAt': observed_at,
                               'snapshotSha256': request.snapshot_sha256, 'fenceGeneration': request.fence_generation,
                               'outcome': proof.outcome, 'verifiedSteps': [
                                   {'stepId': s.step_id, 'inputSha256': s.input_sha256, 'evidenceId': s.evidence_id}
                                   for s in proof.verified_steps]}
                    latest.update(status='applied', evidence=summary, completedAt=c._now())
                    if action == 'release':
                        record.update(status='retired', stopRequested=True, retirementEvidence={
                            'runId': run_id, 'planId': request.plan_id, 'scopeSha256': request.scope_sha256,
                            'challengeId': request.id, 'evidenceId': proof.evidence_id})
                        locks.release_quarantined(document, record, request.fence_generation)
                    else:
                        if request.step_id and proof.outcome == 'not_started':
                            current = approval['stepClaims'].get(request.step_id)
                            if current and 'dispatch' in current:
                                raise RecoveryError('Consumed dispatch cannot be retried')
                            record['steps'][request.step_id].update(status='pending', attempt=None, evidence=None, reason=None)
                        latest['previousEvidence'] = {s.step_id: deepcopy(record['steps'][s.step_id]['evidence'])
                                                      for s in proof.verified_steps}
                        for readback in proof.verified_steps:
                            state = record['steps'][readback.step_id]
                            state.update(status='verified', reason=None, evidence={
                                'runId': run_id, 'stepId': readback.step_id, 'inputSha256': readback.input_sha256,
                                'evidenceId': readback.evidence_id, 'verifiedAt': observed_at})
                            if readback.step_id in formation.FORMATION_STEPS | {'credentials', 'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'}:
                                state['evidence']['formation'] = formation.bind(record, readback.formation, _instant(c._now()))
                            if readback.step_id == 'credentials':
                                state['evidence']['credentials'] = credentials.validate_evidence(readback.credentials,
                                    record['intent'], record['graph'], run_id, record['formedClusterUuid'],
                                    _instant(c._now()), request.started_at)
                            if readback.step_id == 'core_baseline':
                                state['evidence']['core'] = core.validate_evidence(readback.core, record['intent'], record['graph'],
                                    run_id, record['formedClusterUuid'], record['steps']['credentials']['evidence']['credentials'],
                                    _instant(c._now()), request.started_at)
                            if readback.step_id == 'network_baseline':
                                state['evidence']['network'] = network.bind(record, readback.network, _instant(c._now()), request.started_at)
                            if readback.step_id == 'monitoring':
                                state['evidence']['monitoring'] = monitoring.bind(record, readback.monitoring, _instant(c._now()), request.started_at)
                            if readback.step_id == 'identity_security':
                                state['evidence']['security'] = security.bind(record, readback.security, _instant(c._now()), request.started_at)
                            if readback.step_id == 'certificates':
                                state['evidence']['certificates'] = certificates.bind(record, readback.certificates, _instant(c._now()), request.started_at)
                            if readback.step_id == 'hardware_oob':
                                state['evidence']['hardware'] = hardware.bind(record, readback.hardware, _instant(c._now()), request.started_at)
                            if readback.step_id == 'pc_registration':
                                state['evidence']['registration'] = registration.bind(record, readback.registration, _instant(c._now()), request.started_at)
                            if readback.step_id == 'lifecycle_readiness':
                                state['evidence']['lifecycle'] = lifecycle.bind(record, readback.lifecycle, _instant(c._now()), request.started_at)
                            if readback.step_id == 'workload_standards':
                                state['evidence']['workload'] = workload.bind(record, readback.workload, _instant(c._now()), request.started_at)
                            if readback.step_id == request.step_id and receipt:
                                state['receiptId'] = receipt['id']
                        locks.resume_quarantined(document, record, request.fence_generation)
                        record['stopRequested'] = False
                        record['status'] = 'verified' if all(s['status'] == 'verified' for s in record['steps'].values()) else 'pending'
                        if record['status'] == 'verified':
                            locks.release_verified(document, record)
                    c._event(record, 'reconciliation_applied', actor, recoveryId=request.id, actionName=action)
                    return record
                return c._document_transaction(commit)
        except Exception:
            def blocked(document):
                record = c._record(document['runs'], run_id, actor)
                latest = record['reconciliations'][-1]
                if latest['status'] == 'inspecting' and latest['request']['id'] == request.id:
                    latest.update(status='blocked', reason='trusted_recovery_not_proven', completedAt=c._now())
                    c._event(record, 'reconciliation_blocked', actor, recoveryId=request.id)
                return latest['status'] == 'applied' and latest['request']['id'] == request.id
            # Commit/storage failure may leave inspection durable. Never reset
            # spent dispatch or clear targets even if this diagnostic write fails.
            try:
                applied = c._document_transaction(blocked)
            except Exception:
                raise RecoveryError('Recovery response uncertain; inspect durable state before retry', 503) from None
            if applied:
                raise RecoveryError('Recovery decision committed; inspect durable state before further action', 503) from None
            raise RecoveryError('Recovery decision not applied; inspect current durable state before further action') from None
