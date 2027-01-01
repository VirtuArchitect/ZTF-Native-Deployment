"""B09 independent PE v2 read-back for AHV-HCI-FVM-01; never initiates writes.

Credential leases and other control verifiers are trusted runtime injection,
not HTTP inputs. No live credential provider is installed by this module.
"""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta, timezone
import base64
import hashlib
import ipaddress
import json
import ssl
import urllib.request
import uuid

import deployment_intent as plans
from deployment_approvals import _instant, _iso

FORMATION_STEPS = {'create_cluster', 'verify_formation'}
CONTRACT = 'pe-v2-three-node-ahv-1'
MAX_BODY = 1024 * 1024
MAX_AGE = timedelta(minutes=5)


class FormationError(ValueError):
    pass


@dataclass(frozen=True)
class PECredential:
    name: str
    revision: str
    username: str = field(repr=False)
    password: str = field(repr=False)


@dataclass(frozen=True)
class FormationEvidence:
    contract: str
    cluster_uuid: str
    scope_sha256: str
    observed_at: str
    observation_sha256: str


def validate_evidence(evidence, intent, graph, now=None, expected_uuid=None):
    """Validate typed proof at admission/commit, not a client-supplied assertion."""
    if (type(evidence) is not FormationEvidence or evidence.contract != CONTRACT or
            any(type(v) is not str for v in asdict(evidence).values()) or
            evidence.scope_sha256 != graph['target_scope_sha256'] or
            str(uuid.UUID(evidence.cluster_uuid)) != evidence.cluster_uuid or
            uuid.UUID(evidence.cluster_uuid).int == 0 or
            len(evidence.observation_sha256) != 64 or
            any(c not in '0123456789abcdef' for c in evidence.observation_sha256) or
            (expected_uuid is not None and evidence.cluster_uuid != expected_uuid)):
        raise FormationError('Formation proof does not match the deployment')
    observed = _instant(evidence.observed_at)
    if now is not None and (observed > now or now - observed > MAX_AGE):
        raise FormationError('Formation proof is stale')
    if plans.validate_graph(graph, intent):
        raise FormationError('Formation plan is invalid')
    return asdict(evidence)


def bind(record, evidence, now):
    summary = validate_evidence(evidence, record['intent'], record['graph'], now,
                                record.get('formedClusterUuid'))
    record['formedClusterUuid'] = evidence.cluster_uuid
    return summary


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise FormationError('Prism redirects are forbidden')


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise FormationError('Duplicate Prism response fields')
        result[key] = value
    return result


def _reject_constant(value):
    raise FormationError('Invalid JSON constant')


class PrismV2Reader:
    """GET-only, verified TLS, no environment proxy or credential redirects."""
    def __init__(self, ca_file=None):
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))

    def get(self, vip, path, credential):
        if path not in {'cluster/', 'hosts/?count=4&offset=0'}:
            raise FormationError('Unsupported Prism read')
        # VIP comes exclusively from the validated frozen intent.
        if str(ipaddress.IPv4Address(vip)) != vip:
            raise FormationError('Invalid Prism address')
        token = base64.b64encode(f'{credential.username}:{credential.password}'.encode()).decode('ascii')
        request = urllib.request.Request(
            f'https://{vip}:9440/PrismGateway/services/rest/v2.0/{path}',
            headers={'Accept': 'application/json', 'Authorization': f'Basic {token}'}, method='GET')
        try:
            # Fixed HTTPS URL with an IPv4 address from the frozen plan.
            with self._opener.open(request, timeout=10) as response:  # nosec B310
                if response.status != 200 or response.geturl() != request.full_url:
                    raise FormationError('Prism response is not authoritative')
                body = response.read(MAX_BODY + 1)
            if len(body) > MAX_BODY:
                raise FormationError('Prism response exceeds limit')
            value = json.loads(body.decode('utf-8'), object_pairs_hook=_object,
                               parse_constant=_reject_constant)
            if type(value) is not dict:
                raise FormationError('Prism response is not an object')
            return value
        except Exception:
            raise FormationError('Independent Prism read failed') from None


class PrismFormationProbe:
    """Pinned credentials across cluster/hosts/cluster reads.

    credentials.acquire(name, revision) must hold an immutable PECredential as
    lease.credential and implement check()->None through all reads. A caller must
    install a revision-aware secret store; mutable credential-name lookup is unsafe.
    """
    def __init__(self, credentials, reader=None, clock=None):
        self.credentials = credentials
        self.reader = reader or PrismV2Reader()
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def observe(self, intent, graph, *, credential_ref=None, lifecycle_artifact=None):
        if plans.validate_graph(graph, intent):
            raise FormationError('Formation plan is invalid')
        intent, graph = deepcopy(intent), deepcopy(graph)
        target = intent['targets']['cluster']
        ref = intent['credentials']['pe']
        if credential_ref is not None:
            import deployment_credentials as credentials
            artifact = credentials.parse_artifact(lifecycle_artifact, intent, graph)
            if credential_ref != artifact['accounts']['pe']['desired']:
                raise FormationError('Prism credential transition is outside the approved plan')
            ref = deepcopy(credential_ref)
        try:
            with self.credentials.acquire(ref['name'], ref['version']) as lease:
                credential = lease.credential
                if (type(credential) is not PECredential or credential.name != ref['name'] or
                        type(credential.username) is not str or type(credential.password) is not str or
                        credential.revision != ref['version'] or not credential.username or
                        not credential.password or ':' in credential.username or lease.check() is not None):
                    raise FormationError('Pinned Prism credential is unavailable')
                first = self.reader.get(target['virtual_ip'], 'cluster/', credential)
                hosts = self.reader.get(target['virtual_ip'], 'hosts/?count=4&offset=0', credential)
                last = self.reader.get(target['virtual_ip'], 'cluster/', credential)
                if lease.check() is not None:
                    raise FormationError('Prism credential lease changed')
                identity = ('uuid', 'name', 'cluster_external_ipaddress', 'num_nodes', 'version')
                if any(first[k] != last[k] for k in identity):
                    raise FormationError('Cluster changed during observation')
                if (last['name'] != target['name'] or last['cluster_external_ipaddress'] != target['virtual_ip'] or
                        type(last['num_nodes']) is not int or last['num_nodes'] != 3 or
                        last['version'] != intent['software']['aos']):
                    raise FormationError('Cluster identity or AOS version differs')
                entities = hosts['entities']
                if (type(entities) is not list or len(entities) != 3 or
                        type(hosts['metadata']['total_entities']) is not int or hosts['metadata']['total_entities'] != 3):
                    raise FormationError('Complete three-node inventory is required')
                expected = {n['serial'].casefold(): n for n in target['nodes']}
                seen, host_ids = set(), set()
                for node in entities:
                    serial = node['serial'].casefold()
                    planned = expected[serial]
                    host_id = str(uuid.UUID(node['uuid']))
                    if (serial in seen or host_id in host_ids or uuid.UUID(host_id).int == 0 or
                            node['cluster_uuid'] != last['uuid'] or
                            node['hypervisor_address'] != planned['host_ip'] or
                            node['service_vmexternal_ip'] != planned['cvm_ip'] or
                            node['ipmi_address'] != planned['bmc_ip'] or
                            node['host_type'] != 'HYPER_CONVERGED' or node['hypervisor_type'] != 'kKvm' or
                            node['hypervisor_full_name'] != 'Nutanix '+intent['software']['ahv'] or
                            node['is_degraded'] is not False):
                        raise FormationError('Node membership, AHV version or formation state differs')
                    seen.add(serial)
                    host_ids.add(host_id)
                if seen != set(expected):
                    raise FormationError('Node membership differs')
                digest = hashlib.sha256(plans.canonical_json({'cluster': last, 'hosts': hosts}).encode()).hexdigest()
                evidence = FormationEvidence(CONTRACT, last['uuid'], graph['target_scope_sha256'],
                                              _iso(self.clock()), digest)
                validate_evidence(evidence, intent, graph, self.clock())
                return evidence
        except Exception:
            raise FormationError('Independent cluster formation is not proven') from None


class FormationVerifier:
    """Compose with existing trusted verifiers; never treat job success as proof."""
    def __init__(self, probe, other):
        self.probe, self.other = probe, other

    def verify(self, intent, graph, run_id, step_id):
        if step_id not in FORMATION_STEPS:
            return self.other.verify(intent, graph, run_id, step_id)
        from deployment_controller import Verification
        proof = self.probe.observe(intent, graph)
        step = next(s for s in graph['steps'] if s['id'] == step_id)
        return Verification(run_id, step_id, step['input_sha256'], 'pe:'+str(uuid.uuid4()), proof)


class FormationReconciler:
    """Add fresh PE read-back inside an existing B08 exclusion lease.

    Does not prove quiescence, not_started, or safe release. The inner provider must
    still establish every B08 condition and verify all other controls independently.
    """
    def __init__(self, probe, other):
        self.probe, self.other = probe, other

    @contextmanager
    def inspect(self, request, record):
        with self.other.inspect(request, record) as lease:
            proof = lease.evidence
            if request.action == 'resume' and any(s.step_id in FORMATION_STEPS | {'credentials', 'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'} for s in proof.verified_steps):
                lifecycle = next((s.credentials for s in proof.verified_steps
                                  if s.step_id == 'credentials' and s.credentials is not None), None)
                options = {}
                if lifecycle is not None:
                    import deployment_credentials as credentials
                    artifact = credentials.parse_artifact(lifecycle.artifact, record['intent'], record['graph'])
                    options = {'credential_ref': artifact['accounts']['pe']['desired'],
                               'lifecycle_artifact': lifecycle.artifact}
                formation = self.probe.observe(record['intent'], record['graph'], **options)
                validate_evidence(formation, record['intent'], record['graph'],
                                  self.probe.clock(), record.get('formedClusterUuid'))
                proof = replace(proof, verified_steps=tuple(
                    replace(s, formation=formation, evidence_id='pe:'+str(uuid.uuid4()))
                    if s.step_id in FORMATION_STEPS | {'credentials', 'core_baseline', 'network_baseline', 'monitoring', 'identity_security', 'certificates', 'hardware_oob', 'pc_registration', 'lifecycle_readiness', 'workload_standards'} else s for s in proof.verified_steps))

            class Lease:
                evidence = proof

                def check(self):
                    return lease.check()

            yield Lease()
