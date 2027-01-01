"""Planning-only B03 contracts; fixtures are not compatibility recommendations."""
import copy
import hashlib
import json
from pathlib import Path

import pytest

import deployment_intent as contract


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


@pytest.fixture
def intent():
    # Explicit synthetic version/inventory context, never operator defaults.
    return {
        'contract_version': '1.0', 'kind': 'DeploymentIntent',
        'profile_id': 'AHV-HCI-FVM-01', 'deployment_id': 'fixture-site-01',
        'software': {'orchestrator': '1.8.4', 'ztf': '1.5.2', 'foundation': '5.11.1',
                     'aos': '7.5.1.8', 'ahv': '10.0.1', 'pc': '7.5.1',
                     'ncc': '5.1.0', 'lcm': '3.3.0'},
        'builds': {'orchestrator_commit': '1234567890abcdef1234567890abcdef12345678',
                   'ztf_commit': 'abcdef1234567890abcdef1234567890abcdef12'},
        'hardware': {'vendor': 'fixture_vendor', 'model': 'fixture_model',
                     'firmware': {'bios': '1.0.1', 'bmc': '2.0.1', 'nic': '3.0.1', 'storage': '4.0.1'}},
        'targets': {
            'foundation_vm_ip': '192.0.2.10',
            'cluster': {'name': 'HCI-FIXTURE', 'virtual_ip': '192.0.2.100',
                        'nodes': [{'serial': f'FIXTURE-NODE-{i}', 'bmc_ip': f'198.51.100.{10+i}',
                                   'host_ip': f'192.0.2.{20+i}', 'cvm_ip': f'192.0.2.{30+i}',
                                   'role': 'hci', 'bmc_credential': {'name': f'bmc-{i}', 'version': 'revision-1'}}
                                  for i in range(1, 4)]},
            'prism_central': {'uuid': '12345678-1234-1234-1234-123456789abc',
                              'ip': '203.0.113.10', 'mode': 'existing'},
        },
        'images': {'aos': {'filename': 'aos-fixture.tar.gz', 'sha256': digest('aos-fixture'), 'version': '7.5.1.8'},
                   'ahv': {'filename': 'ahv-fixture.iso', 'sha256': digest('ahv-fixture'), 'version': '10.0.1'}},
        'credentials': {key: {'name': f'{key}-fixture', 'version': 'revision-1'}
                        for key in ('hypervisor', 'cluster', 'pe', 'pc')},
        'configuration_bindings': [{'id': key, 'configuration_contract': value, 'sha256': digest(key)}
                                   for key, value in contract.CONFIG_CONTRACTS.items()],
        'requirements': [{'id': key, 'applicability': 'required', 'reason': ''}
                         for key in contract.REQUIREMENTS],
    }


def test_valid_plan_is_deterministic_detached_and_non_executable(intent):
    original = copy.deepcopy(intent)
    graph = contract.build_graph(intent)
    assert intent == original
    assert contract.validate_graph(graph, intent) == []
    assert graph == contract.build_graph(copy.deepcopy(intent))
    assert graph['execution_enabled'] is False
    assert len(graph['steps']) == 16
    assert all(step['execution_enabled'] is False for step in graph['steps'])
    assert {'B04', 'B05', 'B06', 'B18'} <= set(graph['blocked_by'])
    # A closed, sequential DAG; no node can bypass its predecessor's verifier.
    for index, step in enumerate(graph['steps']):
        assert step['depends_on'] == ([graph['steps'][index-1]['id']] if index else [])
        assert step['dependency_outcome'] == 'verified'
        assert step['authorization_required_before_execution'] is True
    assert len(set(graph['resources'])) == 5
    intent['targets']['cluster']['nodes'][0]['serial'] = 'CHANGED'
    assert contract.validate_graph(graph, intent)


def test_key_and_registry_order_do_not_change_plan(intent):
    graph = contract.build_graph(intent)
    reordered = dict(reversed(list(intent.items())))
    for key in ('configuration_bindings', 'requirements'):
        reordered[key] = list(reversed(intent[key]))
    reordered['targets'] = copy.deepcopy(intent['targets'])
    reordered['targets']['cluster']['nodes'].reverse()
    assert graph == contract.build_graph(reordered)


@pytest.mark.parametrize('key', ['orchestrator', 'ztf', 'foundation', 'aos', 'ahv', 'pc', 'ncc', 'lcm'])
@pytest.mark.parametrize('invalid', [None, '', 'TBD', 'TBC', 'latest', '5.x'])
def test_every_software_version_is_required_explicitly(intent, key, invalid):
    intent['software'][key] = invalid
    assert contract.validate_intent(intent)
    with pytest.raises(contract.IntentError):
        contract.build_graph(intent)


@pytest.mark.parametrize('key', ['bios', 'bmc', 'nic', 'storage'])
def test_firmware_is_not_defaulted(intent, key):
    del intent['hardware']['firmware'][key]
    assert contract.validate_intent(intent)


@pytest.mark.parametrize('alias', ['current', 'default', 'active', 'stable', 'HEAD', 'main', 'master'])
def test_credential_versions_cannot_use_mutable_aliases(intent, alias):
    intent['credentials']['pe']['version'] = alias
    assert contract.validate_intent(intent)


@pytest.mark.parametrize('key', ['vendor', 'model'])
def test_hardware_is_operator_supplied(intent, key):
    intent['hardware'][key] = 'autodetect'
    assert contract.validate_intent(intent)


@pytest.mark.parametrize('mutation', [
    lambda i: i.update(contract_version='2.0'),
    lambda i: i.update(profile_id='FCA'),
    lambda i: i['software'].update(ztf='2.0.0'),
    lambda i: i['targets']['prism_central'].update(mode='deploy'),
    lambda i: i['targets']['cluster']['nodes'].pop(),
    lambda i: i['targets']['cluster']['nodes'][0].update(role='compute_only'),
    lambda i: i['targets']['cluster']['nodes'][1].update(serial='fixture-node-1'),
    lambda i: i['targets']['cluster']['nodes'][1].update(host_ip='192.0.2.21'),
    lambda i: i['targets'].update(foundation_vm_ip='127.0.0.1'),
    lambda i: i['targets'].update(foundation_vm_ip='::1'),
    lambda i: i['targets'].update(foundation_vm_ip='https://user:secret@example.invalid'),
    lambda i: i['images']['aos'].update(version='different'),
    lambda i: i['images']['ahv'].update(filename='../ahv.iso'),
    lambda i: i['images']['ahv'].update(sha256='0'*64),
    lambda i: i['builds'].update(orchestrator_commit='f'*40),
    lambda i: i['credentials']['pe'].update(version='latest'),
    lambda i: i['configuration_bindings'][0].update(configuration_contract='workflow:post-foundation-baseline'),
    lambda i: i['configuration_bindings'].__setitem__(1, copy.deepcopy(i['configuration_bindings'][0])),
    lambda i: i['requirements'].__setitem__(1, copy.deepcopy(i['requirements'][0])),
    lambda i: i['requirements'][0].update(applicability='not_applicable', reason='Cannot automate'),
    lambda i: i['requirements'][3].update(applicability='not_applicable'),
])
def test_wrong_profile_targets_bindings_and_exclusions_fail(intent, mutation):
    mutation(intent)
    assert contract.validate_intent(intent)


def test_exclusion_is_recorded_but_never_authorized(intent):
    requirement = next(r for r in intent['requirements'] if r['id'] == 'protection_restore')
    requirement.update(applicability='not_applicable', reason='Proposed exclusion awaiting scope review')
    graph = contract.build_graph(intent)
    step = next(s for s in graph['steps'] if s['id'] == 'protection_restore')
    assert step['applicability'] == 'not_applicable'
    assert step['authorization_required_before_execution']
    assert 'B02' in graph['blocked_by']
    assert 'B17' not in graph['blocked_by']


@pytest.mark.parametrize('mutation', [
    lambda i: i['software'].update(ncc='5.1.1'),
    lambda i: i['hardware']['firmware'].update(bios='1.0.2'),
    lambda i: i['targets']['cluster'].update(virtual_ip='192.0.2.101'),
    lambda i: i['targets']['prism_central'].update(uuid='abcdef12-1234-1234-1234-123456789abc'),
    lambda i: i['images']['aos'].update(sha256=digest('new-image')),
    lambda i: i['configuration_bindings'][0].update(sha256=digest('new-yaml')),
    lambda i: i['credentials']['pe'].update(version='revision-2'),
    lambda i: i['targets']['cluster']['nodes'][0]['bmc_credential'].update(version='revision-2'),
])
def test_every_material_change_invalidates_frozen_graph(intent, mutation):
    graph = contract.build_graph(intent)
    mutation(intent)
    updated = contract.build_graph(intent)
    assert graph['plan_id'] != updated['plan_id']
    assert all(a['input_sha256'] != b['input_sha256'] for a, b in zip(graph['steps'], updated['steps']))
    assert contract.validate_graph(graph, intent)


@pytest.mark.parametrize('mutation', [
    lambda g: g.update(execution_enabled=True),
    lambda g: g['steps'][3].update(depends_on=[]),
    lambda g: g['steps'][3].update(authorization_required_before_execution=False),
    lambda g: g['steps'][3].update(handler_contract='arbitrary.command'),
    lambda g: g['steps'][3].update(input_sha256=digest('other-input')),
    lambda g: g.update(blocked_by=[]),
    lambda g: g['steps'].reverse(),
])
def test_graph_tampering_is_rejected_even_with_recomputed_hash(intent, mutation):
    graph = contract.build_graph(intent)
    mutation(graph)
    body = {k: v for k, v in graph.items() if k not in {'graph_sha256', 'plan_id'}}
    graph['graph_sha256'] = digest(contract.canonical_json(body))
    graph['plan_id'] = 'deployment-plan-' + graph['graph_sha256']
    assert contract.validate_graph(graph, intent)


def test_unknown_fields_and_secrets_are_not_echoed(intent):
    intent['credentials']['pe']['password'] = 'DO-NOT-ECHO-secret'
    errors = contract.validate_intent(intent)
    assert errors
    assert 'DO-NOT-ECHO' not in str(errors)
    assert 'password' not in str(errors)


def test_schemas_are_detached_and_checked_in_exports_match():
    root = Path(__file__).resolve().parents[1]
    for name, factory in [('intent', contract.intent_schema), ('graph', contract.graph_schema)]:
        schema = factory()
        assert schema == json.loads((root / 'schemas' / 'deployment' / f'{name}-v1.schema.json').read_text())
        schema['required'].clear()
        assert factory()['required']


def test_operator_template_fails_until_inputs_are_filled():
    root = Path(__file__).resolve().parents[1]
    template = json.loads((root / 'examples' / 'deployment' / 'ahv-hci-fvm-01.intent.template.json').read_text())
    errors = contract.validate_intent(template)
    assert errors and any('$.software.foundation' in error for error in errors)
    assert any('$.hardware.vendor' in error for error in errors)


def test_cli_valid_invalid_and_graph_verification(intent, tmp_path, capsys):
    path = tmp_path / 'intent.json'
    path.write_text(json.dumps(intent))
    assert contract.main(['--intent', str(path)]) == 0
    captured = capsys.readouterr()
    graph = json.loads(captured.out)
    graph_path = tmp_path / 'graph.json'
    graph_path.write_text(json.dumps(graph))
    assert contract.main(['--intent', str(path), '--verify-graph', str(graph_path)]) == 0
    assert json.loads(capsys.readouterr().out)['execution_enabled'] is False
    intent['software']['foundation'] = None
    path.write_text(json.dumps(intent))
    assert contract.main(['--intent', str(path)]) == 2
    assert json.loads(capsys.readouterr().err)['valid'] is False


@pytest.mark.parametrize('contents', [b'{"kind":1,"kind":2}', b'{"secret":"DO-NOT-ECHO"',
                                    b'\xff', b' '* (contract.MAX_BYTES + 1)],
                         ids=['duplicate-keys', 'malformed', 'non-utf8', 'oversized'])
def test_cli_rejects_duplicate_malformed_non_utf8_and_oversized_input(tmp_path, capsys, contents):
    path = tmp_path / 'untrusted.json'
    path.write_bytes(contents)
    assert contract.main(['--intent', str(path)]) == 2
    output = capsys.readouterr().err
    assert 'DO-NOT-ECHO' not in output
    assert str(path) not in output


def test_planning_and_schema_cli_have_no_execution_side_effects(intent, capsys, monkeypatch):
    # Contract tooling has no server import and no adapter/secret/network route.
    import socket
    import subprocess
    monkeypatch.setattr(socket, 'create_connection', lambda *a, **kw: pytest.fail('network call'))
    monkeypatch.setattr(subprocess, 'Popen', lambda *a, **kw: pytest.fail('subprocess call'))
    assert contract.validate_graph(contract.build_graph(intent), intent) == []
    assert contract.main(['--schema', 'intent']) == 0
    assert json.loads(capsys.readouterr().out)['title'].startswith('DeploymentIntent')
