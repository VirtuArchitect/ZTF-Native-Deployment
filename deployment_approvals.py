"""B04 approval binding and single-use claims; no workflow/job execution.

Actors must come from the authenticated server session, never request JSON.
All mutations share the storage backend's atomic document transaction. A claim
is an authorization receipt, not proof of target state or execution admission.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import uuid

import deployment_intent as plans
from storage_backend import StorageError

CONTRACT_VERSION = '1.0'
CONFIRMATION = 'DEPLOY FOUNDATION VM'
TTL = timedelta(hours=24)
MAX_REQUESTS = 1000  # Fail closed at capacity; never prune replay receipts.


class ApprovalError(ValueError):
    def __init__(self, message, status=400):
        self.status = status
        super().__init__(message)


def decode_request(content, required):
    """Reject duplicate/unknown fields without echoing request content."""
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError()
            result[key] = value
        return result

    try:
        if len(content) > plans.MAX_BYTES:
            raise ValueError()
        data = json.loads(content.decode('utf-8'), object_pairs_hook=unique)
        if type(data) is not dict or set(data) != set(required):
            raise ValueError()
        return data
    except (ValueError, UnicodeError, RecursionError):
        raise ApprovalError('Request must be bounded UTF-8 JSON with exactly the documented fields') from None


def _actor(actor, roles):
    if (not isinstance(actor, dict) or actor.get('role') not in roles or
            not isinstance(actor.get('username'), str) or
            not 1 <= len(actor['username']) <= 128):
        raise ApprovalError('Authenticated role is not permitted', 403)
    return actor['username']


def _instant(value):
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            raise ValueError()
        return parsed.astimezone(timezone.utc)
    except (ValueError, AttributeError, TypeError):
        raise ApprovalError('Approval timestamps are invalid', 403) from None


def _iso(value):
    return value.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')


def binding_for(intent, graph):
    if plans.validate_graph(graph, intent):
        raise ApprovalError('Frozen plan or intent is invalid')
    return {
        'contractVersion': CONTRACT_VERSION, 'profileId': graph['profile_id'],
        'planId': graph['plan_id'], 'intentSha256': graph['intent_sha256'],
        'graphSha256': graph['graph_sha256'],
        'targetScopeSha256': graph['target_scope_sha256'],
        'versionContextSha256': graph['version_context_sha256'],
        'steps': {step['id']: step['input_sha256'] for step in graph['steps']},
    }


class DeploymentApprovalService:
    def __init__(self, storage, directory: Path, clock=None):
        self.storage = storage
        self.path = directory / 'deployment-approvals.json'
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def _now(self):
        now = self.clock()
        if now.tzinfo is None:
            raise StorageError('Approval clock must be timezone aware')
        return now.astimezone(timezone.utc)

    def _transaction(self, operation):
        def apply(document):
            if (type(document) is not dict or document.get('contractVersion') != CONTRACT_VERSION or
                    type(document.get('requests')) is not dict):
                raise StorageError('Deployment approval state invalid')
            return operation(document['requests'])

        return self.storage.atomic_update_json(
            self.path, {'contractVersion': CONTRACT_VERSION, 'requests': {}}, apply,
        )

    @staticmethod
    def _find(records, aid):
        record = records.get(aid)
        if record is None:
            raise ApprovalError('Deployment approval not found', 404)
        if type(record) is not dict or record.get('contractVersion') != CONTRACT_VERSION:
            raise StorageError('Deployment approval record invalid')
        return record

    def _live(self, record, now=None):
        requested = _instant(record.get('requestedAt'))
        expires = _instant(record.get('expiresAt'))
        now = now or self._now()
        if expires <= requested or expires - requested > TTL or now < requested or now >= expires:
            raise ApprovalError('Deployment approval expired or outside its validity window', 403)

    @staticmethod
    def _event(record, action, user, now, **metadata):
        record['events'].append({'action': action, 'actor': user, 'at': _iso(now), **metadata})

    @staticmethod
    def _same_plan(record, intent, graph):
        # Validate both the stored frozen snapshot and the fresh supplied bundle.
        if binding_for(record['intent'], record['graph']) != record['binding']:
            raise StorageError('Stored deployment approval binding is invalid')
        if binding_for(intent, graph) != record['binding']:
            raise ApprovalError('Inputs do not match the approved frozen plan', 409)

    def request(self, intent, graph, actor):
        user = _actor(actor, {'admin', 'operator'})
        intent, graph = deepcopy(intent), deepcopy(graph)
        binding = binding_for(intent, graph)

        def create(records):
            if len(records) >= MAX_REQUESTS:
                raise ApprovalError('Deployment approval store at capacity; retention review required', 409)
            now = self._now()
            aid = str(uuid.uuid4())
            record = {
                'id': aid, 'contractVersion': CONTRACT_VERSION, 'status': 'pending',
                'requestedBy': user, 'requestedAt': _iso(now), 'expiresAt': _iso(now + TTL),
                'decidedBy': None, 'decidedAt': None, 'binding': binding,
                'intent': intent, 'graph': graph, 'run': None, 'stepClaims': {},
                'executionEnabled': False, 'events': [],
            }
            self._event(record, 'requested', user, now)
            records[aid] = record
            return record

        return self._transaction(create)

    def get(self, aid, actor):
        user = _actor(actor, {'admin', 'operator'})

        def read(records):
            record = self._find(records, aid)
            if actor['role'] != 'admin' and record['requestedBy'] != user:
                raise ApprovalError('Deployment approval is not visible to this actor', 403)
            return record

        return self._transaction(read)

    def decide(self, aid, decision, actor):
        user = _actor(actor, {'admin'})
        if decision not in {'approved', 'rejected'}:
            raise ApprovalError('Unsupported decision')

        def decide(records):
            record = self._find(records, aid)
            self._live(record)
            if record['status'] != 'pending':
                raise ApprovalError('Deployment approval has already been decided', 409)
            if record['requestedBy'].casefold() == user.casefold():
                raise ApprovalError('Self-approval or self-decision is not allowed', 403)
            self._same_plan(record, record['intent'], record['graph'])
            now = self._now()
            self._live(record, now)
            record.update(status=decision, decidedBy=user, decidedAt=_iso(now))
            self._event(record, decision, user, now)
            return record

        return self._transaction(decide)

    def revoke(self, aid, actor):
        user = _actor(actor, {'admin'})

        def revoke(records):
            record = self._find(records, aid)
            if record['status'] not in {'pending', 'approved'}:
                raise ApprovalError('Deployment approval cannot be revoked in its current state', 409)
            record['status'] = 'revoked'
            self._event(record, 'revoked', user, self._now())
            return record

        return self._transaction(revoke)

    def _approved(self, record, intent, graph):
        self._live(record)
        if record['status'] != 'approved':
            raise ApprovalError('Deployment approval is not approved', 403)
        if (not record.get('decidedBy') or
                record['decidedBy'].casefold() == record['requestedBy'].casefold()):
            raise ApprovalError('Independent approval is required', 403)
        decided = _instant(record.get('decidedAt'))
        if not _instant(record['requestedAt']) <= decided < _instant(record['expiresAt']) or decided > self._now():
            raise ApprovalError('Approval decision is outside its validity window', 403)
        self._same_plan(record, intent, graph)

    def launch_claim(self, aid, intent, graph, confirmation, actor):
        user = _actor(actor, {'admin'})
        if confirmation != CONFIRMATION:
            raise ApprovalError('Exact Foundation VM destructive confirmation is required', 403)
        intent, graph = deepcopy(intent), deepcopy(graph)

        def claim(records):
            record = self._find(records, aid)
            self._approved(record, intent, graph)
            if record['run'] is not None:
                raise ApprovalError('Deployment approval already claimed for a run', 409)
            now = self._now()
            self._live(record, now)
            record['run'] = {'id': str(uuid.uuid4()), 'claimedBy': user, 'claimedAt': _iso(now)}
            self._event(record, 'run_claimed', user, now, runId=record['run']['id'])
            return record

        return self._transaction(claim)

    def step_claim(self, aid, intent, graph, run_id, step_id, step_digest, actor):
        user = _actor(actor, {'admin'})
        if any(type(value) is not str for value in (run_id, step_id, step_digest)):
            raise ApprovalError('Run, step and step digest must be strings')
        intent, graph = deepcopy(intent), deepcopy(graph)

        def claim(records):
            record = self._find(records, aid)
            self._approved(record, intent, graph)
            run = record['run']
            if not run or run['id'] != run_id or run['claimedBy'] != user:
                raise ApprovalError('Step claim does not match the run and its administrator', 403)
            approved_digest = record['binding']['steps'].get(step_id)
            if approved_digest is None or approved_digest != step_digest:
                raise ApprovalError('Step or input digest is outside approved scope', 409)
            if step_id in record['stepClaims']:
                raise ApprovalError('Step authorization has already been consumed', 409)
            step = next(step for step in record['graph']['steps'] if step['id'] == step_id)
            if any(dep not in record['stepClaims'] for dep in step['depends_on']):
                raise ApprovalError('Predecessor authorization has not been claimed', 409)
            now = self._now()
            self._live(record, now)
            receipt = {'id': str(uuid.uuid4()), 'approvalId': aid, 'runId': run_id,
                       'stepId': step_id, 'inputSha256': step_digest,
                       'claimedBy': user, 'claimedAt': _iso(now), 'executionEnabled': False}
            record['stepClaims'][step_id] = receipt
            self._event(record, 'step_claimed', user, now, runId=run_id, stepId=step_id)
            return receipt

        return self._transaction(claim)

    def check_run(self, aid, intent, graph, run_id, actor):
        """Internal read of a still-approved run, including its frozen snapshot."""
        user = _actor(actor, {'admin'})
        intent, graph = deepcopy(intent), deepcopy(graph)

        def check(records):
            record = self._find(records, aid)
            self._approved(record, intent, graph)
            if not record.get('run') or record['run']['id'] != run_id or record['run']['claimedBy'] != user:
                raise ApprovalError('Run does not match the approval administrator', 403)
            self._live(record, self._now())
            return record

        return self._transaction(check)

    def check_run_binding(self, aid, intent, graph, run_id, actor):
        """Recovery lineage only, including expired/revoked authority.

        Does not authorize execution, dispatch consumption or resume. Safe
        retirement must remain possible after authority has expired/revoked.
        """
        user = _actor(actor, {'admin'})
        intent, graph = deepcopy(intent), deepcopy(graph)

        def check(records):
            record = self._find(records, aid)
            self._same_plan(record, intent, graph)
            run = record.get('run')
            requested, expires = _instant(record['requestedAt']), _instant(record['expiresAt'])
            if (record.get('status') not in {'approved', 'revoked'} or not run or
                    run.get('id') != run_id or run.get('claimedBy') != user or
                    not record.get('decidedBy') or
                    record['decidedBy'].casefold() == record['requestedBy'].casefold() or
                    expires <= requested or expires - requested > TTL or
                    not requested <= _instant(record['decidedAt']) <= _instant(run['claimedAt']) < expires or
                    _instant(run['claimedAt']) > self._now()):
                raise ApprovalError('Recovery does not match an independently approved run', 403)
            return record
        return self._transaction(check)

    def dispatch_claim(self, aid, intent, graph, run_id, step_id, receipt_id, actor, *, consume=True):
        """Revalidate a B04 reservation and optionally spend its one dispatch attempt.

        Internal controller interface, deliberately absent from the HTTP claim API.
        A failed/uncertain handler call remains spent; it must never be retried
        automatically. This receipt is not execution or verification evidence.
        """
        user = _actor(actor, {'admin'})
        intent, graph = deepcopy(intent), deepcopy(graph)

        def claim(records):
            record = self._find(records, aid)
            self._approved(record, intent, graph)
            run = record.get('run')
            if not run or run.get('id') != run_id or run.get('claimedBy') != user:
                raise ApprovalError('Dispatch does not match the run administrator', 403)
            receipt = record.get('stepClaims', {}).get(step_id)
            if (not receipt or receipt.get('id') != receipt_id or
                    receipt.get('approvalId') != aid or receipt.get('runId') != run_id or
                    receipt.get('stepId') != step_id or receipt.get('claimedBy') != user or
                    receipt.get('inputSha256') != record['binding']['steps'].get(step_id)):
                raise ApprovalError('Dispatch requires the bound step reservation', 403)
            if 'dispatch' in receipt:
                raise ApprovalError('Step dispatch attempt has already been consumed', 409)
            now = self._now()
            self._live(record, now)
            if consume:
                receipt['dispatch'] = {'id': str(uuid.uuid4()), 'claimedAt': _iso(now), 'claimedBy': user}
                self._event(record, 'dispatch_claimed', user, now, runId=run_id, stepId=step_id)
            return receipt

        return self._transaction(claim)
