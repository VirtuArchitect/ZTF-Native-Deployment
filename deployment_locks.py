"""B07 target ownership within the controller's atomic journal transaction.

No lease timeout or automatic takeover: quarantined remote work can outlive a
worker. Tokens fence cooperative dispatch/handler boundaries, not vendor APIs.
"""
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Callable

import deployment_intent as plans
from storage_backend import StorageError


class FenceError(ValueError):
    pass


def resources_for(intent, graph):
    if plans.validate_graph(graph, intent):
        raise FenceError('Target scope must come from a valid frozen plan')
    targets = intent['targets']
    addresses = [targets['foundation_vm_ip'], targets['cluster']['virtual_ip'], targets['prism_central']['ip']]
    addresses += [node[key] for node in targets['cluster']['nodes'] for key in ('bmc_ip', 'host_ip', 'cvm_ip')]
    # Unified address namespace detects aliases across roles/renamed inventory.
    return sorted(set(graph['resources']) | {f'endpoint:{ip}' for ip in addresses})


def validate_registry(document):
    """Validate before every journal operation; never reset corrupt ownership."""
    if (type(document.get('fenceSequence')) is not int or document['fenceSequence'] < 0 or
            type(document.get('targetLocks')) is not dict):
        raise StorageError('Deployment target lock state is invalid')
    try:
        owners = {}
        scopes = {}
        for resource, lock in document['targetLocks'].items():
            if (type(resource) is not str or not resource or type(lock) is not dict or
                    set(lock) != {'runId', 'planId', 'generation', 'resources', 'status'} or
                    type(lock['generation']) is not int or not 0 < lock['generation'] <= document['fenceSequence'] or
                    lock['status'] not in {'held', 'quarantined'} or
                    lock['runId'] not in document['runs']):
                raise ValueError()
            record = document['runs'][lock['runId']]
            if lock['runId'] not in scopes:
                scopes[lock['runId']] = resources_for(record['intent'], record['graph'])
            expected = scopes[lock['runId']]
            if (lock['planId'] != record['graph']['plan_id'] or lock['resources'] != expected or
                    resource not in expected):
                raise ValueError()
            previous = owners.setdefault(lock['runId'], lock)
            if previous != lock:
                raise ValueError()
        for lock in owners.values():
            if any(document['targetLocks'].get(key) != lock for key in lock['resources']):
                raise ValueError()
        for run_id, record in document['runs'].items():
            receipt = record.get('targetFence')
            if receipt is None:
                if run_id in owners:
                    raise ValueError()
                continue
            if (type(receipt) is not dict or receipt.get('runId') != run_id or
                    receipt.get('status') != 'held' or type(receipt.get('generation')) is not int or
                    not 0 < receipt['generation'] <= document['fenceSequence']):
                raise ValueError()
            if record.get('targetFenceReleased') is True:
                if record['status'] not in {'verified', 'retired'} or run_id in owners:
                    raise ValueError()
                if record['status'] == 'retired':
                    evidence = record['retirementEvidence']
                    if (evidence['runId'] != run_id or evidence['planId'] != receipt['planId'] or
                            evidence['scopeSha256'] != record['graph']['target_scope_sha256']):
                        raise ValueError()
            else:
                owner = owners.get(run_id)
                if (owner is None or owner['resources'] != receipt.get('resources') or
                        owner['planId'] != receipt.get('planId') or
                        (owner['status'] == 'held' and owner != receipt) or
                        (owner['status'] == 'quarantined' and owner['generation'] <= receipt['generation'])):
                    raise ValueError()
    except (KeyError, TypeError, ValueError):
        raise StorageError('Deployment target lock state is invalid') from None


def acquire(document, record):
    """All-or-nothing under the same transaction as B06 attempt reservation."""
    resources = resources_for(record['intent'], record['graph'])
    existing = record.get('targetFence')
    if existing is not None:
        assert_owned(document, record)
        return deepcopy(existing)
    if any(key in document['targetLocks'] for key in resources):
        raise FenceError('Deployment targets are already reserved')
    document['fenceSequence'] += 1
    receipt = {'runId': record['id'], 'planId': record['graph']['plan_id'],
               'generation': document['fenceSequence'], 'resources': resources, 'status': 'held'}
    for key in resources:
        document['targetLocks'][key] = deepcopy(receipt)
    record['targetFence'] = deepcopy(receipt)
    record['targetFenceQuarantined'] = False
    return deepcopy(receipt)


def assert_owned(document, record, receipt=None):
    receipt = receipt or record.get('targetFence')
    if (type(receipt) is not dict or receipt.get('status') != 'held' or
            receipt != record.get('targetFence') or receipt.get('runId') != record['id'] or
            receipt.get('planId') != record['graph']['plan_id'] or
            receipt.get('resources') != resources_for(record['intent'], record['graph']) or
            any(document['targetLocks'].get(key) != receipt for key in receipt['resources'])):
        raise FenceError('Deployment target fence is no longer owned')


def quarantine(document, record):
    """Invalidate an active token but keep every target unavailable."""
    receipt = record.get('targetFence')
    if receipt is None:
        return
    assert_owned(document, record)
    document['fenceSequence'] += 1
    blocked = {**receipt, 'generation': document['fenceSequence'], 'status': 'quarantined'}
    for key in receipt['resources']:
        document['targetLocks'][key] = deepcopy(blocked)
    record['targetFenceQuarantined'] = True
    # Keep the attempt's original receipt as immutable lineage, now invalid.


def release_verified(document, record):
    """Only completed, independently verified runs can release automatically."""
    if record['status'] != 'verified' or any(s['status'] != 'verified' for s in record['steps'].values()):
        raise FenceError('Target release requires a fully verified deployment')
    assert_owned(document, record)
    for key in record['targetFence']['resources']:
        del document['targetLocks'][key]
    record['targetFenceReleased'] = True


def quarantined_owner(document, record):
    resources = resources_for(record['intent'], record['graph'])
    owner = document['targetLocks'].get(resources[0])
    if (not owner or owner['runId'] != record['id'] or owner['status'] != 'quarantined' or
            owner['planId'] != record['graph']['plan_id'] or owner['resources'] != resources or
            any(document['targetLocks'].get(key) != owner for key in resources)):
        raise FenceError('Complete quarantined target ownership is required')
    return deepcopy(owner)


def resume_quarantined(document, record, generation):
    owner = quarantined_owner(document, record)
    if owner['generation'] != generation:
        raise FenceError('Quarantined ownership changed during reconciliation')
    document['fenceSequence'] += 1
    receipt = {**owner, 'generation': document['fenceSequence'], 'status': 'held'}
    for key in owner['resources']:
        document['targetLocks'][key] = deepcopy(receipt)
    record.update(targetFence=deepcopy(receipt), targetFenceQuarantined=False)


def release_quarantined(document, record, generation):
    owner = quarantined_owner(document, record)
    if (owner['generation'] != generation or record['status'] != 'retired' or
            not record.get('retirementEvidence')):
        raise FenceError('Bound retirement evidence is required for target release')
    document['fenceSequence'] += 1
    for key in owner['resources']:
        del document['targetLocks'][key]
    record['targetFenceReleased'] = True


@dataclass(frozen=True)
class ExecutionFence:
    run_id: str
    plan_id: str
    generation: int
    resources: tuple[str, ...]
    ownership_check: Callable[[], None] = field(repr=False, compare=False)
    mutation_check: Callable[[], None] = field(repr=False, compare=False)

    def check(self):
        self.ownership_check()

    def before_mutation(self):
        self.mutation_check()
