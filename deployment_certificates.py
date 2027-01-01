"""B15 read-only installed-certificate acceptance; CSR/import remain restricted."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import uuid

import deployment_core as core
import deployment_credentials as credentials
import deployment_intent as plans
import deployment_security as security
from deployment_approvals import _instant, _iso

CONTRACT = 'deployment-certificate-baseline.v1'
TLS_VERSIONS = {'TLSv1.2': ssl.TLSVersion.TLSv1_2, 'TLSv1.3': ssl.TLSVersion.TLSv1_3}


class CertificateError(ValueError):
    pass


def addresses(intent):
    return {intent['targets']['cluster']['virtual_ip'], intent['targets']['prism_central']['ip']} | {
        n['cvm_ip'] for n in intent['targets']['cluster']['nodes']}


def _digest(value):
    return type(value) is str and re.fullmatch(r'[a-f0-9]{64}', value) is not None


def _name(value):
    if type(value) is not str or len(value) > 253:
        return False
    try:
        return str(ipaddress.ip_address(value)) == value
    except ValueError:
        return value == value.lower() and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part)
            for part in value.split('.')) and '.' in value


def parse_artifact(data, intent, graph, credential_summary, run_id, cluster_uuid):
    try:
        refs = credentials.desired_refs(credential_summary, intent, graph, run_id, cluster_uuid)
        binding = next(b for b in intent['configuration_bindings'] if b['id'] == 'certificates')
        if (plans.validate_graph(graph, intent) or type(data) is not bytes or len(data) > 65536 or
                hashlib.sha256(data).hexdigest() != binding['sha256']):
            raise ValueError()
        config = json.loads(data.decode('utf-8'), object_pairs_hook=core._unique)
        if (type(config) is not dict or set(config) != {'ztf_orchestrator', 'target', 'plan'} or
                plans.canonical_json(config).encode() != data or config['ztf_orchestrator'] != {
                    'workflow_family': 'post_foundation', 'execution_mode': 'orchestrator_managed_plan'} or
                config['target'] != {'prism_element_ip': intent['targets']['cluster']['virtual_ip'],
                    'cluster_name': intent['targets']['cluster']['name'], 'prism_central_ip': intent['targets']['prism_central']['ip'],
                    'pe_credential': refs['pe']['name'], 'cvm_credential': refs['cluster']['name'], 'pc_credential': refs['pc']['name']}):
            raise ValueError()
        plan = config['plan']
        if (type(plan) is not dict or set(plan) != {'workflow', 'operations'} or plan['workflow'] != 'pe-certificate-baseline' or
                type(plan['operations']) is not list or len(plan['operations']) != 1):
            raise ValueError()
        op = plan['operations'][0]
        if (type(op) is not dict or set(op) != {'id', 'mode', 'reviewed', 'values'} or op['id'] != 'validate_certificate' or
                op['mode'] != 'evidence' or type(op['reviewed']) is not bool):
            raise ValueError()
        policy = op['values']
        if (type(policy) is not dict or set(policy) != {'trust_bundle', 'minimum_tls', 'minimum_validity_days', 'revocation', 'endpoints'} or
                policy['minimum_tls'] not in TLS_VERSIONS or type(policy['minimum_validity_days']) is not int or
                not 30 <= policy['minimum_validity_days'] <= 365 or policy['revocation'] != 'external_chain_evidence'):
            raise ValueError()
        ref = policy['trust_bundle']
        if (type(ref) is not dict or set(ref) != {'name', 'version', 'sha256'} or not security._token(ref['name']) or
                not security._token(ref['version']) or ref['version'].lower() in {'latest', 'current', 'active', 'default'} or not _digest(ref['sha256'])):
            raise ValueError()
        endpoints, seen = policy['endpoints'], set()
        if type(endpoints) is not list or len(endpoints) != 5:
            raise ValueError()
        for e in endpoints:
            if (type(e) is not dict or set(e) != {'address', 'port', 'server_name', 'leaf_sha256'} or
                    e['address'] not in addresses(intent) or e['address'] in seen or type(e['port']) is not int or e['port'] != 9440 or
                    not _name(e['server_name']) or not _digest(e['leaf_sha256'])):
                raise ValueError()
            seen.add(e['address'])
        if seen != addresses(intent):
            raise ValueError()
        return config
    except Exception:
        raise CertificateError('Approved certificate artifact is invalid') from None


def policy_for(config):
    return config['plan']['operations'][0]['values']


@dataclass(frozen=True)
class TrustBundle:
    name: str
    revision: str
    pem: bytes = field(repr=False)


def validate_trust(material, reference, minimum_tls):
    if (type(material) is not TrustBundle or material.name != reference['name'] or material.revision != reference['version'] or
            type(material.pem) is not bytes or not 1 <= len(material.pem) <= 131072 or
            hashlib.sha256(material.pem).hexdigest() != reference['sha256']):
        raise CertificateError('Pinned certificate trust material is unavailable')
    try:
        pem = material.pem.decode('ascii')
        if not re.fullmatch(r'(?:\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*){1,16}', pem):
            raise ValueError()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = TLS_VERSIONS[minimum_tls]
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.hostname_checks_common_name = False
        context.load_verify_locations(cadata=pem)
        return context
    except Exception:
        raise CertificateError('Approved certificate trust bundle is invalid') from None


@dataclass(frozen=True)
class RevocationEvidence:
    leaf_sha256: str
    checked_at: str
    report_sha256: str
    chain_good: bool


@dataclass(frozen=True)
class CertificateObservation:
    address: str
    port: int
    server_name: str
    leaf_sha256: str
    not_before: str
    not_after: str
    sans: tuple[tuple[str, str], ...]
    tls_version: str
    cipher_bits: int
    chain_verified: bool
    hostname_verified: bool
    revocation: RevocationEvidence


class TLSReader:
    """TLS handshake only to the frozen IP; no HTTP, DNS target lookup or secrets.

    revocation.check(endpoint, leaf_der, trust_bundle) must independently verify
    authenticated, fresh revocation status of the leaf AND issuing chain. No
    online revocation implementation is installed or inferred from TLS success.
    """
    def __init__(self, revocation):
        self.revocation = revocation

    def read(self, endpoint, trust, policy):
        try:
            context = validate_trust(trust, policy['trust_bundle'], policy['minimum_tls'])
            with socket.create_connection((endpoint['address'], endpoint['port']), timeout=10) as raw:
                with context.wrap_socket(raw, server_hostname=endpoint['server_name']) as connection:
                    der, peer = connection.getpeercert(binary_form=True), connection.getpeercert()
                    if type(der) is not bytes or not 1 <= len(der) <= 65536:
                        raise ValueError()
                    digest = hashlib.sha256(der).hexdigest()
                    if digest != endpoint['leaf_sha256']:
                        raise ValueError()
                    revocation = deepcopy(self.revocation.check(deepcopy(endpoint), der, trust))
                    if type(revocation) is not RevocationEvidence or revocation.leaf_sha256 != digest:
                        raise ValueError()
                    return CertificateObservation(endpoint['address'], endpoint['port'], endpoint['server_name'], digest,
                        _iso(datetime.fromtimestamp(ssl.cert_time_to_seconds(peer['notBefore']), timezone.utc)),
                        _iso(datetime.fromtimestamp(ssl.cert_time_to_seconds(peer['notAfter']), timezone.utc)),
                        tuple((kind, str(ipaddress.ip_address(value)) if kind == 'IP Address' else value.lower() if kind == 'DNS' else value)
                              for kind, value in peer['subjectAltName'] if kind in {'DNS', 'IP Address'}),
                        connection.version(), connection.cipher()[2], True, True, revocation)
        except Exception:
            raise CertificateError('Independent certificate handshake or revocation check failed') from None


@dataclass(frozen=True)
class CertificateEvidence:
    run_id: str
    plan_id: str
    input_sha256: str
    cluster_uuid: str
    observed_at: str
    active_references_sha256: str
    security_input_sha256: str
    trust_sha256: str
    artifact: bytes = field(repr=False)
    endpoints: tuple[CertificateObservation, ...]


def validate_evidence(proof, intent, graph, run_id, cluster_uuid, credential_summary, core_summary, network_summary,
                      monitoring_summary, security_summary, now=None, since=None):
    if type(proof) is not CertificateEvidence:
        raise CertificateError('Independent typed certificate evidence is required')
    security.validate_evidence(security.from_summary(security_summary), intent, graph, run_id, cluster_uuid,
                               credential_summary, core_summary, network_summary, monitoring_summary)
    config = parse_artifact(proof.artifact, intent, graph, credential_summary, run_id, cluster_uuid)
    policy = policy_for(config)
    step = next(s for s in graph['steps'] if s['id'] == 'certificates')
    if (proof.run_id != run_id or proof.plan_id != graph['plan_id'] or proof.cluster_uuid != cluster_uuid or
            proof.input_sha256 != step['input_sha256'] or proof.security_input_sha256 != security_summary['inputSha256'] or
            proof.trust_sha256 != policy['trust_bundle']['sha256'] or
            proof.active_references_sha256 != core.refs_digest(credential_summary, intent, graph, run_id, cluster_uuid)):
        raise CertificateError('Certificate evidence is outside the verified deployment scope')
    expected = {e['address']: e for e in policy['endpoints']}
    observed, seen = _instant(proof.observed_at), set()
    if type(proof.endpoints) is not tuple or len(proof.endpoints) != 5:
        raise CertificateError('All five approved management endpoints require certificate proof')
    for e in proof.endpoints:
        if type(e) is not CertificateObservation or e.address not in expected or e.address in seen:
            raise CertificateError('Certificate endpoint identity is invalid')
        target, rev = expected[e.address], e.revocation
        try:
            san = ('IP Address', str(ipaddress.ip_address(e.server_name)))
        except ValueError:
            san = ('DNS', e.server_name)
        if (type(e.port) is not int or e.port != target['port'] or e.server_name != target['server_name'] or
                e.leaf_sha256 != target['leaf_sha256'] or type(e.sans) is not tuple or not 1 <= len(e.sans) <= 64 or
                any(type(s) is not tuple or len(s) != 2 or any(type(v) is not str or len(v) > 253 for v in s) or
                    s[0] not in {'DNS', 'IP Address'} for s in e.sans) or san not in e.sans or
                e.tls_version not in TLS_VERSIONS or TLS_VERSIONS[e.tls_version] < TLS_VERSIONS[policy['minimum_tls']] or
                type(e.cipher_bits) is not int or e.cipher_bits < 128 or e.chain_verified is not True or e.hostname_verified is not True or
                _instant(e.not_before) > observed or _instant(e.not_after) < observed+timedelta(days=policy['minimum_validity_days']) or
                (now is not None and (_instant(e.not_before) > now or _instant(e.not_after) < now+timedelta(days=policy['minimum_validity_days']))) or
                type(rev) is not RevocationEvidence or rev.leaf_sha256 != e.leaf_sha256 or not _digest(rev.report_sha256) or rev.chain_good is not True or
                _instant(rev.checked_at) > observed or observed-_instant(rev.checked_at) > timedelta(minutes=5) or
                (since is not None and _instant(rev.checked_at) < _instant(since))):
            raise CertificateError('Certificate trust, SAN, validity, TLS or revocation acceptance is unproven')
        seen.add(e.address)
    if ((now is not None and (observed > now or now-observed > timedelta(minutes=5))) or
            (since is not None and observed < _instant(since))):
        raise CertificateError('Certificate evidence is stale')
    return {'contract': CONTRACT, 'runId': run_id, 'planId': proof.plan_id, 'inputSha256': proof.input_sha256,
        'clusterUuid': cluster_uuid, 'observedAt': proof.observed_at, 'activeReferencesSha256': proof.active_references_sha256,
        'securityInputSha256': proof.security_input_sha256, 'trustSha256': proof.trust_sha256, 'artifact': config,
        'endpoints': [asdict(e) for e in proof.endpoints]}


def bind(record, proof, now, since):
    deps = [record['steps'][sid]['evidence'][key] for sid, key in [('credentials', 'credentials'), ('core_baseline', 'core'),
        ('network_baseline', 'network'), ('monitoring', 'monitoring'), ('identity_security', 'security')]]
    return validate_evidence(proof, record['intent'], record['graph'], record['id'], record['formedClusterUuid'], *deps, now, since)


def from_summary(s):
    if (type(s) is not dict or set(s) != {'contract', 'runId', 'planId', 'inputSha256', 'clusterUuid', 'observedAt',
            'activeReferencesSha256', 'securityInputSha256', 'trustSha256', 'artifact', 'endpoints'} or s['contract'] != CONTRACT):
        raise CertificateError('Stored certificate evidence is invalid')
    endpoints = [CertificateObservation(**dict(e, sans=tuple(tuple(v) for v in e['sans']), revocation=RevocationEvidence(**e['revocation'])))
                 for e in s['endpoints']]
    return CertificateEvidence(s['runId'], s['planId'], s['inputSha256'], s['clusterUuid'], s['observedAt'],
        s['activeReferencesSha256'], s['securityInputSha256'], s['trustSha256'], plans.canonical_json(s['artifact']).encode(), tuple(endpoints))


class CertificateProbe:
    def __init__(self, store, reader, configurations, clock):
        self.store, self.reader, self.configurations, self.clock = store, reader, configurations, clock

    def observe(self, intent, graph, run_id, *dependencies):
        try:
            intent, graph, dependencies = deepcopy((intent, graph, dependencies))
            cs, cp, ns, ms, ss = dependencies
            security.validate_evidence(security.from_summary(ss), intent, graph, run_id, cs['clusterUuid'], cs, cp, ns, ms)
            data = self.configurations('certificates')
            policy = policy_for(parse_artifact(data, intent, graph, cs, run_id, cs['clusterUuid']))
            ref = policy['trust_bundle']
            with self.store.acquire(ref['name'], ref['version']) as lease:
                validate_trust(lease.material, ref, policy['minimum_tls'])
                if lease.check() is not None:
                    raise CertificateError('Certificate trust lease is unavailable')
                material = lease.material
                endpoints = tuple(deepcopy(self.reader.read(deepcopy(e), material, deepcopy(policy))) for e in policy['endpoints'])
                if lease.check() is not None or lease.material != material:
                    raise CertificateError('Certificate trust lease changed')
                proof = CertificateEvidence(run_id, graph['plan_id'], next(s['input_sha256'] for s in graph['steps'] if s['id'] == 'certificates'),
                    cs['clusterUuid'], _iso(self.clock()), core.refs_digest(cs, intent, graph, run_id, cs['clusterUuid']),
                    ss['inputSha256'], ref['sha256'], data, endpoints)
                validate_evidence(proof, intent, graph, run_id, cs['clusterUuid'], *dependencies, self.clock())
                return proof
        except Exception:
            raise CertificateError('Independent certificate observation is not proven') from None


class CertificateVerifier:
    def __init__(self, observer, pe_probe, dependencies_for_run, other):
        self.observer, self.pe_probe, self.dependencies_for_run, self.other = observer, pe_probe, dependencies_for_run, other

    def verify(self, intent, graph, run_id, step_id):
        if step_id != 'certificates':
            return self.other.verify(intent, graph, run_id, step_id)
        from deployment_controller import Verification
        deps = deepcopy(self.dependencies_for_run(run_id))
        proof = deepcopy(self.observer.observe(intent, graph, run_id, *deps))
        pe = self.pe_probe.observe(intent, graph, credential_ref=deps[0]['artifact']['accounts']['pe']['desired'],
            lifecycle_artifact=plans.canonical_json(deps[0]['artifact']).encode())
        validate_evidence(proof, intent, graph, run_id, pe.cluster_uuid, *deps, self.pe_probe.clock())
        return Verification(run_id, step_id, proof.input_sha256, 'certificate:'+uuid.uuid4().hex, pe, certificates=proof)


class CertificateReconciler:
    def __init__(self, observer, other):
        self.observer, self.other = observer, other

    @contextmanager
    def inspect(self, request, record):
        with self.other.inspect(request, record) as lease:
            proof = lease.evidence
            if request.action == 'resume' and any(s.step_id == 'certificates' for s in proof.verified_steps):
                deps = [record['steps'][sid]['evidence'][key] for sid, key in [('credentials', 'credentials'), ('core_baseline', 'core'),
                    ('network_baseline', 'network'), ('monitoring', 'monitoring'), ('identity_security', 'security')]]
                evidence = deepcopy(self.observer.observe(record['intent'], record['graph'], record['id'], *deepcopy(deps)))
                bind(record, evidence, None, request.started_at)
                proof = replace(proof, verified_steps=tuple(replace(s, certificates=evidence) if s.step_id == 'certificates' else s
                                                         for s in proof.verified_steps))
            class Lease:
                evidence = proof
                def check(self):
                    return lease.check()
            yield Lease()
