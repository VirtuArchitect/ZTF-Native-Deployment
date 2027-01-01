"""Synthetic B15 public CA and observations; no actual target certificates."""
from datetime import timedelta
from pathlib import Path
import hashlib
import json

import deployment_certificates as certificates
import deployment_security as security
import deployment_monitoring as monitoring
import deployment_network as network
import deployment_core as core
import deployment_credentials as credentials
from deployment_approvals import _instant, _iso
from deployment_intent import canonical_json
from tests.deployment_core_fixtures import artifact_for as core_artifact, proof_for as core_proof
from tests.deployment_credential_fixtures import proof_for as credential_proof
from tests.deployment_network_fixtures import proof_for as network_proof
from tests.deployment_monitoring_fixtures import proof_for as monitoring_proof
from tests.deployment_security_fixtures import proof_for as security_proof

PUBLIC_CA = (Path(__file__).parent/'fixtures'/'b15'/'synthetic-ca.pem').read_bytes()


def artifact_for(intent):
    config = json.loads(core_artifact(intent))
    config['plan'] = {'workflow': 'pe-certificate-baseline', 'operations': [{'id': 'validate_certificate',
        'mode': 'evidence', 'reviewed': False, 'values': {'trust_bundle': {
            'name': 'certificate-ca-fixture', 'version': 'revision-1', 'sha256': hashlib.sha256(PUBLIC_CA).hexdigest()},
        'minimum_tls': 'TLSv1.2', 'minimum_validity_days': 30, 'revocation': 'external_chain_evidence',
        'endpoints': [{'address': a, 'port': 9440, 'server_name': a,
                       'leaf_sha256': hashlib.sha256(('synthetic-leaf-'+a).encode()).hexdigest()}
                      for a in sorted(certificates.addresses(intent))]}}]}
    return canonical_json(config).encode()


def endpoint_for(e, now):
    return certificates.CertificateObservation(e['address'], e['port'], e['server_name'], e['leaf_sha256'],
        _iso(_instant(now)-timedelta(days=1)), _iso(_instant(now)+timedelta(days=90)),
        (('IP Address', e['server_name']),), 'TLSv1.3', 256, True, True,
        certificates.RevocationEvidence(e['leaf_sha256'], now, 'd'*64, True))


def proof_for(intent, graph, run, now, cluster_uuid='11111111-1111-1111-1111-111111111111'):
    cs = credentials.validate_evidence(credential_proof(intent, graph, run, now), intent, graph, run, cluster_uuid)
    cp = core.validate_evidence(core_proof(intent, graph, run, now), intent, graph, run, cluster_uuid, cs)
    ns = network.validate_evidence(network_proof(intent, graph, run, now), intent, graph, run, cluster_uuid, cs, cp)
    ms = monitoring.validate_evidence(monitoring_proof(intent, graph, run, now), intent, graph, run, cluster_uuid, cs, cp, ns)
    ss = security.validate_evidence(security_proof(intent, graph, run, now), intent, graph, run, cluster_uuid, cs, cp, ns, ms)
    data = artifact_for(intent)
    policy = certificates.policy_for(json.loads(data))
    return certificates.CertificateEvidence(run, graph['plan_id'], next(s['input_sha256'] for s in graph['steps'] if s['id'] == 'certificates'),
        cluster_uuid, now, core.refs_digest(cs, intent, graph, run, cluster_uuid), ss['inputSha256'], policy['trust_bundle']['sha256'],
        data, tuple(endpoint_for(e, now) for e in policy['endpoints']))
