"""Versioned, read-only plans for the AHV-HCI-FVM-01 profile.

This module does not resolve references, contact targets, import server.py,
grant approvals, or execute workflows. JSON schemas describe the wire format;
validate_intent also enforces profile and cross-field constraints.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys

VERSION = '1.0'
PROFILE = 'AHV-HCI-FVM-01'
MAX_BYTES = 1024 * 1024

# Closed registries: IDs are contracts, never commands or arbitrary entry points.
CONFIG_WORKFLOWS = {
    'foundation': 'cluster-create-foundation-vm',
    'core': 'post-foundation-baseline',
    'network': 'pe-network-baseline',
    'monitoring': 'pe-monitoring-baseline',
    'security': 'pe-security-hardening',
    'certificates': 'pe-certificate-baseline',
    'hardware': 'hardware-out-of-band-baseline',
    'registration': 'post-foundation-baseline',
}
CONFIG_CONTRACTS = {key: f'workflow:{value}' for key, value in CONFIG_WORKFLOWS.items()}
CONFIG_CONTRACTS.update({key: f'candidate:{key}.v1' for key in (
    'credential_lifecycle', 'identity', 'lifecycle', 'workload', 'protection', 'acceptance')})
# requirement, bound configurations, current implementation boundary, backlog
TASKS = (
    ('credentials', ('credential_lifecycle',), 'incomplete_credential_lifecycle', 'B14'),
    ('core_baseline', ('core',), 'mapped_scripts_require_verifiers', 'B10'),
    ('network_baseline', ('network',), 'mapped_scripts_require_verifiers', 'B11'),
    ('monitoring', ('monitoring',), 'manual_and_evidence_controls', 'B12'),
    ('identity_security', ('security', 'identity'), 'manual_and_blocked_controls', 'B13'),
    ('certificates', ('certificates',), 'manual_blocked_and_evidence_controls', 'B13'),
    ('hardware_oob', ('hardware',), 'blocked_and_evidence_controls', 'B15'),
    ('pc_registration', ('registration',), 'mapped_scripts_require_verifiers', 'B11'),
    ('lifecycle_readiness', ('lifecycle',), 'requires_inventory_and_compatibility_evidence', 'B15'),
    ('workload_standards', ('workload',), 'requires_workload_adapter_and_verifier', 'B16'),
    ('protection_restore', ('protection',), 'requires_protection_and_restore_adapter', 'B17'),
    ('acceptance', ('acceptance',), 'requires_fail_closed_acceptance', 'B18'),
)
REQUIREMENTS = tuple(item[0] for item in TASKS)
MANDATORY = {'credentials', 'core_baseline', 'network_baseline', 'pc_registration',
             'lifecycle_readiness', 'workload_standards', 'acceptance'}


def _object(properties):
    return {'type': 'object', 'properties': properties,
            'required': list(properties), 'additionalProperties': False}


def _text(pattern=None, minimum=1, maximum=128):
    result = {'type': 'string', 'minLength': minimum, 'maxLength': maximum}
    if pattern:
        result['pattern'] = pattern
    return result


def _array(items, minimum, maximum):
    return {'type': 'array', 'items': items, 'minItems': minimum, 'maxItems': maximum}


def _const(value):
    return {'const': value}


IDENTIFIER = r'^[A-Za-z0-9][A-Za-z0-9_.-]*$'
EXACT_VERSION = r'^[A-Za-z0-9][A-Za-z0-9_.+-]*$'
SHA256 = r'^[0-9a-f]{64}$'
UUID = r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'


def intent_schema():
    """Return a fresh JSON Schema (2020-12) for the closed v1 wire format."""
    version = _text(EXACT_VERSION)
    address = _text(maximum=45)  # semantic check below: v1 profile uses IPv4
    ref = _object({'name': _text(IDENTIFIER), 'version': _text(IDENTIFIER)})
    image = _object({'filename': _text(r'^[A-Za-z0-9][A-Za-z0-9_.+-]*$', maximum=255),
                     'sha256': _text(SHA256), 'version': version})
    schema = _object({
        'contract_version': _const(VERSION), 'kind': _const('DeploymentIntent'),
        'profile_id': _const(PROFILE), 'deployment_id': _text(IDENTIFIER),
        'software': _object({key: version for key in (
            'orchestrator', 'ztf', 'foundation', 'aos', 'ahv', 'pc', 'ncc', 'lcm')}),
        'builds': _object({key: _text(r'^[0-9a-f]{40}$')
                           for key in ('orchestrator_commit', 'ztf_commit')}),
        'hardware': _object({
            'vendor': _text(IDENTIFIER), 'model': _text(IDENTIFIER),
            'firmware': _object({key: version for key in ('bios', 'bmc', 'nic', 'storage')}),
        }),
        'targets': _object({
            'foundation_vm_ip': address,
            'cluster': _object({
                'name': _text(IDENTIFIER), 'virtual_ip': address,
                'nodes': _array(_object({
                    'serial': _text(IDENTIFIER), 'bmc_ip': address,
                    'host_ip': address, 'cvm_ip': address, 'role': _const('hci'),
                    'bmc_credential': ref,
                }), 3, 3),
            }),
            'prism_central': _object({'uuid': _text(UUID), 'ip': address,
                                      'mode': _const('existing')}),
        }),
        'images': _object({'aos': image, 'ahv': image}),
        'credentials': _object({key: ref for key in ('hypervisor', 'cluster', 'pe', 'pc')}),
        'configuration_bindings': _array(_object({
            'id': {'enum': list(CONFIG_CONTRACTS)},
            'configuration_contract': {'enum': sorted(set(CONFIG_CONTRACTS.values()))},
            'sha256': _text(SHA256),
        }), len(CONFIG_CONTRACTS), len(CONFIG_CONTRACTS)),
        'requirements': _array(_object({
            'id': {'enum': list(REQUIREMENTS)},
            'applicability': {'enum': ['required', 'not_applicable']},
            'reason': _text(minimum=0, maximum=512),
        }), len(REQUIREMENTS), len(REQUIREMENTS)),
    })
    return {'$schema': 'https://json-schema.org/draft/2020-12/schema',
            'title': 'DeploymentIntent 1.0 for AHV-HCI-FVM-01', **schema}


def graph_schema():
    schema = _object({
        'contract_version': _const(VERSION), 'kind': _const('DeploymentGraph'),
        'profile_id': _const(PROFILE), 'deployment_id': _text(IDENTIFIER),
        'intent_sha256': _text(SHA256), 'graph_sha256': _text(SHA256),
        'plan_id': _text(r'^deployment-plan-[0-9a-f]{64}$', maximum=80),
        'read_only': _const(True), 'execution_enabled': _const(False),
        'status': _const('planning_only'),
        'target_scope_sha256': _text(SHA256),
        'version_context_sha256': _text(SHA256),
        'resources': _array(_text(maximum=256), 5, 5),
        'blocked_by': _array(_text(IDENTIFIER), 1, 32),
        'steps': _array(_object({
            'id': _text(IDENTIFIER), 'phase': _text(IDENTIFIER),
            'depends_on': _array(_text(IDENTIFIER), 0, 32),
            'dependency_outcome': _const('verified'),
            'target_resources': _array(_text(maximum=256), 1, 5),
            'requirement': _text(IDENTIFIER),
            'applicability': {'enum': ['required', 'not_applicable']},
            'applicability_reason': _text(minimum=0, maximum=512),
            'configuration_bindings': _array(_text(IDENTIFIER), 0, len(CONFIG_CONTRACTS)),
            'input_sha256': _text(SHA256),
            'implementation_boundary': _text(IDENTIFIER),
            'handler_contract': _text(IDENTIFIER),
            'verifier_contract': _text(IDENTIFIER),
            'authorization_required_before_execution': _const(True),
            'execution_enabled': _const(False),
            'completion_evidence': _text(IDENTIFIER),
        }), 16, 16),
    })
    return {'$schema': 'https://json-schema.org/draft/2020-12/schema',
            'title': 'DeploymentGraph 1.0 for AHV-HCI-FVM-01', **schema}


def _shape(value, schema, path='$'):
    """Validate the deliberately small JSON Schema vocabulary used above.

    This is not a general JSON Schema implementation. Schema factories are the
    single source for both exported wire schemas and this internal validator.
    Diagnostics expose field locations, never supplied values or unknown keys.
    """
    errors = []
    if 'const' in schema and (type(value) is not type(schema['const']) or value != schema['const']):
        return [f'{path}: unsupported constant']
    if 'enum' in schema and (type(value) is not str or value not in schema['enum']):
        return [f'{path}: unsupported choice']
    kind = schema.get('type')
    expected = {'object': dict, 'array': list, 'string': str}.get(kind)
    if expected and type(value) is not expected:
        return [f'{path}: expected {kind}']
    if kind == 'object':
        if set(value) - set(schema['properties']):
            errors.append(f'{path}: unsupported fields; secret values are not accepted')
        for key in schema['required']:
            if key not in value:
                errors.append(f'{path}.{key}: required')
        for key, subschema in schema['properties'].items():
            if key in value:
                errors.extend(_shape(value[key], subschema, f'{path}.{key}'))
    elif kind == 'array':
        if not schema['minItems'] <= len(value) <= schema['maxItems']:
            errors.append(f'{path}: invalid item count')
        # Bound error work even when an untrusted Python caller bypasses JSON I/O.
        for index, item in enumerate(value[:schema['maxItems']]):
            errors.extend(_shape(item, schema['items'], f'{path}[{index}]'))
    elif kind == 'string':
        if not schema['minLength'] <= len(value) <= schema['maxLength']:
            errors.append(f'{path}: invalid length')
        if schema.get('pattern') and re.fullmatch(schema['pattern'], value) is None:
            errors.append(f'{path}: invalid format')
    return errors


_PLACEHOLDERS = {'unknown', 'pending', 'tbd', 'todo', 'latest', 'autodetect',
                 'replace', 'changeme', 'placeholder', 'unconfirmed', 'none', 'null',
                 'x', 'any', 'all'}


def _specified(value):
    parts = re.split(r'[_.+\-]', value.lower())
    return value.strip() == value and not any(part in _PLACEHOLDERS for part in parts)


def validate_intent(intent):
    errors = _shape(intent, intent_schema())
    if errors:
        return errors
    # Every hardware and software field is supplied by the operator, never defaulted.
    fields = [(f'$.software.{k}', v) for k, v in intent['software'].items()]
    fields += [(f'$.hardware.{k}', intent['hardware'][k]) for k in ('vendor', 'model')]
    fields += [(f'$.hardware.firmware.{k}', v) for k, v in intent['hardware']['firmware'].items()]
    for path, value in fields:
        if not _specified(value):
            errors.append(f'{path}: an explicit confirmed value is required')
        elif (path.startswith('$.software.') or path.startswith('$.hardware.firmware.')) and not re.search(r'[0-9]', value):
            errors.append(f'{path}: an explicit version containing a digit is required')
    if not re.fullmatch(r'v?1\.[0-9][A-Za-z0-9_.+-]*', intent['software']['ztf']):
        errors.append('$.software.ztf: the confirmed profile requires a pinned ZTF 1.x runtime')
    for key, digest in intent['builds'].items():
        if len(set(digest)) == 1:
            errors.append(f'$.builds.{key}: placeholder build identity is not accepted')
    targets = intent['targets']
    addresses = [('$.targets.foundation_vm_ip', targets['foundation_vm_ip']),
                 ('$.targets.cluster.virtual_ip', targets['cluster']['virtual_ip']),
                 ('$.targets.prism_central.ip', targets['prism_central']['ip'])]
    serials = set()
    for index, node in enumerate(targets['cluster']['nodes']):
        path = f'$.targets.cluster.nodes[{index}]'
        if node['serial'].casefold() in serials:
            errors.append(f'{path}.serial: duplicate inventory identity')
        serials.add(node['serial'].casefold())
        addresses.extend((f'{path}.{key}', node[key]) for key in ('bmc_ip', 'host_ip', 'cvm_ip'))
    seen = set()
    for path, value in addresses:
        try:
            address = ipaddress.IPv4Address(value)
            if address.is_unspecified or address.is_multicast or address.is_loopback or int(address) == 0xffffffff:
                raise ValueError()
            if str(address) in seen:
                errors.append(f'{path}: duplicate target address')
            seen.add(str(address))
        except ValueError:
            errors.append(f'{path}: expected unicast IPv4 target')
    if targets['prism_central']['uuid'] == '00000000-0000-0000-0000-000000000000':
        errors.append('$.targets.prism_central.uuid: existing target identity is required')
    for key, image in intent['images'].items():
        if image['version'] != intent['software'][key]:
            errors.append(f'$.images.{key}.version: must match software version')
        if len(set(image['sha256'])) == 1:
            errors.append(f'$.images.{key}.sha256: placeholder digest is not accepted')
        if not _specified(image['filename']):
            errors.append(f'$.images.{key}.filename: an inventory filename is required')
    for index, ref in enumerate(list(intent['credentials'].values()) +
                                [n['bmc_credential'] for n in targets['cluster']['nodes']]):
        if not _specified(ref['name']) or not _specified(ref['version']):
            errors.append(f'$.credential_references[{index}]: explicit name and version are required')
        elif ref['version'].lower() in {'current', 'default', 'active', 'stable', 'head', 'main', 'master'}:
            errors.append(f'$.credential_references[{index}].version: mutable aliases are not accepted')
    configurations = {}
    for index, binding in enumerate(intent['configuration_bindings']):
        if binding['id'] in configurations:
            errors.append(f'$.configuration_bindings[{index}].id: duplicate binding')
        configurations[binding['id']] = binding
        if binding['configuration_contract'] != CONFIG_CONTRACTS[binding['id']]:
            errors.append(f'$.configuration_bindings[{index}].configuration_contract: does not match binding')
        if len(set(binding['sha256'])) == 1:
            errors.append(f'$.configuration_bindings[{index}].sha256: placeholder digest is not accepted')
    if set(configurations) != set(CONFIG_CONTRACTS):
        errors.append('$.configuration_bindings: every profile binding is required exactly once')
    requirements = {}
    for index, item in enumerate(intent['requirements']):
        if item['id'] in requirements:
            errors.append(f'$.requirements[{index}].id: duplicate requirement')
        requirements[item['id']] = item
        if item['applicability'] == 'not_applicable':
            if item['id'] in MANDATORY:
                errors.append(f'$.requirements[{index}]: core profile requirement cannot be excluded')
            if not item['reason'].strip():
                errors.append(f'$.requirements[{index}].reason: exclusion rationale is required')
        elif item['reason']:
            errors.append(f'$.requirements[{index}].reason: must be empty for required work')
    if set(requirements) != set(REQUIREMENTS):
        errors.append('$.requirements: every profile requirement must be declared exactly once')
    return errors


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)


def _digest(value):
    return hashlib.sha256(canonical_json(value).encode('utf-8')).hexdigest()


class IntentError(ValueError):
    def __init__(self, errors):
        self.errors = errors
        super().__init__('; '.join(errors))


def build_graph(intent):
    """Freeze a validated snapshot into a non-executable deterministic DAG."""
    intent = copy.deepcopy(intent)
    errors = validate_intent(intent)
    if errors:
        raise IntentError(errors)
    # Order of keyed registries/inventory is immaterial; task order is profile-owned.
    intent['configuration_bindings'].sort(key=lambda x: x['id'])
    intent['requirements'].sort(key=lambda x: x['id'])
    intent['targets']['cluster']['nodes'].sort(key=lambda x: x['serial'].casefold())
    intent_sha = _digest(intent)
    target_sha = _digest(intent['targets'])
    versions_sha = _digest({'hardware': intent['hardware'], 'software': intent['software'],
                           'builds': intent['builds']})
    resources = [f'cluster-intent:{_digest({"name": intent["targets"]["cluster"]["name"], "nodes": [n["serial"].casefold() for n in intent["targets"]["cluster"]["nodes"]]})}',
                 f'prism-central:{intent["targets"]["prism_central"]["uuid"]}']
    resources += [f'node:{n["serial"].casefold()}' for n in intent['targets']['cluster']['nodes']]
    configs = {b['id']: b for b in intent['configuration_bindings']}
    requirements = {r['id']: r for r in intent['requirements']}
    steps = []

    def step(identifier, phase, requirement, bindings, boundary):
        selected = requirements.get(requirement, {'applicability': 'required', 'reason': ''})
        steps.append({
            'id': identifier, 'phase': phase,
            'depends_on': [steps[-1]['id']] if steps else [],
            'dependency_outcome': 'verified',
            'target_resources': list(resources),
            'requirement': requirement,
            'applicability': selected['applicability'], 'applicability_reason': selected['reason'],
            'configuration_bindings': list(bindings),
            'input_sha256': _digest({'intent_sha256': intent_sha, 'step': identifier,
                                     'configuration_bindings': [configs[key] for key in bindings]}),
            'implementation_boundary': boundary,
            'handler_contract': f'deployment.{identifier}.v1',
            'verifier_contract': f'deployment.{identifier}.verify.v1',
            'authorization_required_before_execution': True,
            'execution_enabled': False,
            'completion_evidence': f'{identifier}.verified',
        })

    step('preflight', 'validate', 'profile_preflight', tuple(CONFIG_CONTRACTS), 'requires_profile_and_runtime_validation')
    step('create_cluster', 'foundation', 'cluster_creation', ('foundation',), 'guarded_foundation_job_requires_controller')
    step('verify_formation', 'verify', 'cluster_formation', (), 'requires_independent_pe_verifier')
    for requirement, bindings, boundary, _backlog in TASKS:
        step(requirement, 'acceptance' if requirement == 'acceptance' else 'post_deployment',
             requirement, bindings, boundary)
    step('handoff', 'handoff', 'handoff', (), 'requires_owner_acceptance_and_evidence')
    body = {
        'contract_version': VERSION, 'kind': 'DeploymentGraph', 'profile_id': PROFILE,
        'deployment_id': intent['deployment_id'], 'intent_sha256': intent_sha,
        'read_only': True, 'execution_enabled': False, 'status': 'planning_only',
        'target_scope_sha256': target_sha, 'version_context_sha256': versions_sha,
        'resources': resources,
        'blocked_by': ['B01', 'B02', 'B04', 'B05', 'B06', 'B07', 'B08', 'B09'] +
                      sorted({task[3] for task in TASKS if requirements[task[0]]['applicability'] == 'required'}),
        'steps': steps,
    }
    graph_sha = _digest(body)
    return {**body, 'graph_sha256': graph_sha, 'plan_id': f'deployment-plan-{graph_sha}'}


def validate_graph(graph, intent):
    """Check shape AND regenerate the exact profile graph; hashes are not authority."""
    errors = _shape(graph, graph_schema())
    if errors:
        return errors
    try:
        expected = build_graph(intent)
    except IntentError as exc:
        return exc.errors
    if canonical_json(graph) != canonical_json(expected):
        return ['$.graph: content does not match the frozen intent and profile graph']
    return []


def _read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate JSON key')
            result[key] = value
        return result

    with Path(path).open('rb') as stream:
        content = stream.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise ValueError('input exceeds one MiB')
    return json.loads(content.decode('utf-8'), object_pairs_hook=unique)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Read-only B03 intent and graph contract tooling')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--schema', choices=['intent', 'graph'])
    mode.add_argument('--intent', help='UTF-8 JSON intent to validate and freeze')
    parser.add_argument('--verify-graph', help='Compare stored JSON graph to --intent')
    args = parser.parse_args(argv)
    if args.verify_graph and not args.intent:
        parser.error('--verify-graph requires --intent')
    try:
        if args.schema:
            result = intent_schema() if args.schema == 'intent' else graph_schema()
        else:
            intent = _read_json(args.intent)
            result = build_graph(intent)
            if args.verify_graph:
                errors = validate_graph(_read_json(args.verify_graph), intent)
                if errors:
                    raise IntentError(errors)
                result = {'valid': True, 'plan_id': result['plan_id'], 'execution_enabled': False}
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0
    except IntentError as exc:
        print(json.dumps({'valid': False, 'errors': exc.errors}), file=sys.stderr)
    except (OSError, ValueError, RecursionError):
        # No path, input contents, parser excerpt, or secrets in diagnostics.
        print(json.dumps({'valid': False, 'errors': ['Input must be bounded UTF-8 JSON with unique keys']}), file=sys.stderr)
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
