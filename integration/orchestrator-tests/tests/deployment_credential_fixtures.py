"""Synthetic reference-only B10 contract; never a recommended deployment."""
import deployment_credentials as credentials
import deployment_intent as plans


def artifact_for(intent):
    accounts = {}
    for index, (key, (ref, addresses)) in enumerate(credentials.accounts_for(intent).items()):
        accounts[key] = {'mode': 'verify_only' if key == 'pc' else 'rotate', 'current': ref,
            'desired': ref if key == 'pc' else {'name': f'replacement-{index}', 'version': 'revision-2'},
            'ssh_host_keys': {a: 'SHA256:'+'a'*43 for a in addresses} if key in {'cluster', 'hypervisor'} else {}}
    return plans.canonical_json({'contract': credentials.CONTRACT, 'accounts': accounts,
                                 'external_consumers': 'none'}).encode()


def proof_for(intent, graph, run, now, cluster_uuid='11111111-1111-1111-1111-111111111111'):
    return credentials.CredentialEvidence(run, graph['plan_id'], next(
        s['input_sha256'] for s in graph['steps'] if s['id'] == 'credentials'), cluster_uuid, now,
        artifact_for(intent), tuple(credentials.CredentialCheck(key, True, True, True, True)
                                    for key in credentials.accounts_for(intent)))
