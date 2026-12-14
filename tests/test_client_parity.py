"""Cross-platform contract tests; run with python -m unittest discover -s tests."""
import base64
import importlib.util
import sys
import unittest
from unittest import mock
import hashlib
import tempfile
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]

def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

LINUX = load_module("cbom_linux_discovery_test", ROOT / "client_Linux" / "discovery.py")
WINDOWS = load_module("cbom_windows_discovery_test", ROOT / "client_Windows" / "discovery.py")
WINDOWS_OBSERVATION = load_module("cbom_windows_observation_test", ROOT / "client_Windows" / "observation.py")

def make_certificate(ca=False):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(12345)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)

class ClientContractTests(unittest.TestCase):
    def test_both_clients_import_runtime_certificate_without_location(self):
        der = make_certificate(ca=False)
        cert = x509.load_der_x509_certificate(der)
        for module in (LINUX, WINDOWS):
            with self.subTest(client=module.__name__):
                fp = module.get_certificate_fingerprint(cert)
                obs = {
                    "observation_id": "test-observation",
                    "observed_at": "2026-11-13T00:00:00+00:00",
                    "related_certificates": [{
                        "fingerprint": fp,
                        "certificate_der_b64": base64.b64encode(der).decode("ascii"),
                        "locations": [],
                    }],
                    "tls_observations": [{
                        "endpoint": "127.0.0.1:8443", "process": "openssl pid=123",
                        "tls": {"fingerprint": fp["value"], "tls_version": "TLSv1.3",
                                "cipher": "TLS_AES_256_GCM_SHA384", "server_hostname": "localhost"},
                    }],
                    "listeners": [], "configuration_findings": [], "nginx_config_findings": [],
                }
                imported = module.discover_observation_certificates([("observation_test.json", obs)])
                self.assertEqual(len(imported), 1)
                self.assertEqual(imported[0]["discovery"]["source_type"], "observation_tls")
                self.assertEqual(imported[0]["discovery"]["certificate_paths"], [])
                merged = module.merge_certificate_records(imported)
                correlated, evidence, _, _ = module.correlate_observations(merged, [("observation_test.json", obs)])
                self.assertEqual(correlated[0]["observation"]["status"], "observed")
                self.assertTrue(any(item["type"] == "tls_observation" for item in evidence))

    def test_location_evidence_is_preserved(self):
        der = make_certificate(ca=False)
        cert = x509.load_der_x509_certificate(der)
        location = {"type": "filesystem", "path": "/tmp/test.crt", "discovery_method": "process_argument"}
        for module in (LINUX, WINDOWS):
            with self.subTest(client=module.__name__):
                fp = module.get_certificate_fingerprint(cert)
                obs = {
                    "observation_id": "test-observation", "observed_at": "2026-11-13T00:00:00+00:00",
                    "related_certificates": [{"fingerprint": fp, "certificate_der_b64": base64.b64encode(der).decode(), "locations": [location]}],
                    "tls_observations": [], "listeners": [], "configuration_findings": [], "nginx_config_findings": [],
                }
                imported = module.discover_observation_certificates([("observation_test.json", obs)])
                merged = module.merge_certificate_records(imported)
                _, evidence, _, _ = module.correlate_observations(merged, [("observation_test.json", obs)])
                self.assertTrue(any(item["type"] == "certificate_location" for item in evidence))


    def test_windows_observation_resolves_matching_filesystem_certificate(self):
        der = make_certificate(ca=False)
        cert = x509.load_der_x509_certificate(der)
        pem = cert.public_bytes(serialization.Encoding.PEM)
        fingerprint = hashlib.sha256(der).hexdigest().upper()
        with tempfile.TemporaryDirectory() as tmp:
            cert_path = Path(tmp) / "server.crt"
            cert_path.write_bytes(pem)
            tls_results = [{"tls": {"fingerprint": fingerprint, "certificate_der": der}, "process": "test-service"}]
            findings = [{"certificate_path": str(cert_path), "config_file": "test.conf", "directive": "ssl_certificate"}]
            with mock.patch.object(WINDOWS_OBSERVATION.platform, "system", return_value="Windows"), \
                 mock.patch.object(WINDOWS_OBSERVATION, "CONFIGURATION_ROOTS", []), \
                 mock.patch.object(WINDOWS_OBSERVATION, "run_command", return_value=""):
                locations = WINDOWS_OBSERVATION.resolve_related_certificate_locations(tls_results, findings)
            self.assertEqual(len(locations), 1)
            self.assertEqual(locations[0]["fingerprint"]["value"], fingerprint)
            self.assertEqual(locations[0]["locations"][0]["type"], "filesystem")
            self.assertEqual(locations[0]["locations"][0]["path"], str(cert_path))

    def test_windows_observation_resolves_process_command_line_certificate(self):
        der = make_certificate(ca=False)
        cert = x509.load_der_x509_certificate(der)
        pem = cert.public_bytes(serialization.Encoding.PEM)
        fingerprint = hashlib.sha256(der).hexdigest().upper()
        with tempfile.TemporaryDirectory() as tmp:
            cert_path = Path(tmp) / "process certificate.crt"
            cert_path.write_bytes(pem)
            command = f'openssl s_server -accept 8443 -cert "{cert_path}" -key server.key'
            process_json = __import__("json").dumps([{"pid": 123, "command_line": command}])
            with mock.patch.object(WINDOWS_OBSERVATION.platform, "system", return_value="Windows"), \
                 mock.patch.object(WINDOWS_OBSERVATION, "CONFIGURATION_ROOTS", []), \
                 mock.patch.object(WINDOWS_OBSERVATION, "run_command", side_effect=[process_json, "", ""]):
                locations = WINDOWS_OBSERVATION.resolve_related_certificate_locations(
                    [{"pid": 123, "tls": {"fingerprint": fingerprint, "certificate_der": der}}], []
                )
            self.assertTrue(any(location.get("discovery_method") == "process_argument" for location in locations[0]["locations"]))

    def test_windows_store_inventory_uses_structured_location_not_fake_path(self):
        der = make_certificate(ca=False)
        payload = [{
            "store": "Cert:\\\\LocalMachine\\My",
            "thumbprint": "0123456789ABCDEF",
            "has_private_key": True,
            "der_b64": base64.b64encode(der).decode("ascii"),
        }]
        result = types.SimpleNamespace(returncode=0, stdout=__import__("json").dumps(payload))
        with mock.patch.object(WINDOWS.platform, "system", return_value="Windows"), \
             mock.patch.object(WINDOWS.subprocess, "run", return_value=result):
            records = WINDOWS.discover_windows_certificate_store()
        self.assertEqual(len(records), 1)
        discovery = records[0]["discovery"]
        self.assertEqual(discovery["certificate_paths"], [])
        self.assertEqual(discovery["observation_locations"][0]["type"], "windows_certificate_store")
        self.assertEqual(discovery["observation_locations"][0]["discovery_method"], "windows_certificate_store_scan")
        _, evidence, _, _ = WINDOWS.correlate_observations(records, [])
        location_evidence = next(item for item in evidence if item["type"] == "certificate_location")
        self.assertEqual(location_evidence["source"]["collector"], "discovery")

    def test_root_ca_classification_remains_distinct(self):
        der = make_certificate(ca=True)
        cert = x509.load_der_x509_certificate(der)
        for module in (LINUX, WINDOWS):
            with self.subTest(client=module.__name__):
                record = module.create_record(cert, "ObservationTLS:test", module.get_certificate_fingerprint(cert))
                self.assertTrue(record["certificate"]["basic_constraints"]["ca"])
                self.assertTrue(record["certificate"]["self_signed"])

class CompanyAggregationTests(unittest.TestCase):
    def test_company_cbom_retains_host_specific_locations(self):
        generator = load_module("cbom_generator_test", ROOT / "server" / "generate_cbom.py")
        fingerprint = "AB" * 32
        def record(path):
            return {
                "asset_id": "cert-" + fingerprint.lower()[:32],
                "certificate": {
                    "fingerprint": {"algorithm": "SHA-256", "value": fingerprint},
                    "basic_constraints": {"ca": False}, "self_signed": False,
                    "type": "X.509", "validity": {},
                },
                "discovery": {
                    "certificate_paths": [],
                    "observation_locations": [{"type": "filesystem", "path": path}],
                    "observation_sources": [],
                },
                "observation": {"status": "observed", "runtime_evidence": [], "configuration_evidence": []},
            }
        merged = generator.merge_certificate_records([
            {"hostname": "linux-host", "certificates": [record("/etc/ssl/live.crt")]},
            {"hostname": "windows-host", "certificates": [record("C:/certs/live.crt")]},
        ])
        components = generator.generate_components(merged, [])
        cert = next(c for c in components if c.get("cryptoProperties", {}).get("assetType") == "certificate")
        location_props = [p for p in cert.get("properties", []) if ":host-location:" in p.get("name", "")]
        self.assertEqual(len(location_props), 2)
        self.assertTrue(any("linux-host" in p["name"] for p in location_props))
        self.assertTrue(any("windows-host" in p["name"] for p in location_props))

    def test_unobserved_root_ca_is_still_filtered(self):
        generator = load_module("cbom_generator_root_filter_test", ROOT / "server" / "generate_cbom.py")
        records = [{"certificate": {"basic_constraints": {"ca": True}, "self_signed": True}}]
        actionable, stats = generator.filter_actionable_certificates(records)
        self.assertEqual(actionable, [])
        self.assertEqual(stats["root_ca"], 1)


class DashboardIntegrationTests(unittest.TestCase):
    def test_machine_inventory_reads_native_store_location_property(self):
        dashboard_server = load_module("cbom_dashboard_server_test", ROOT / "web_app" / "server.py")
        component = {"properties": [
            {"name": "org.cbom-generator:host-observation:windows-host", "value": "observed"},
            {"name": "org.cbom-generator:host-location:windows-host:0",
             "value": '{"type":"windows_certificate_store","path":"Cert:\\\\LocalMachine\\My\\ABCD","store":"Cert:\\\\LocalMachine\\My"}'},
        ]}
        status, paths, native_locations, runtime = dashboard_server.component_host_evidence(component, "windows-host")
        self.assertEqual(status, "observed")
        self.assertEqual(paths, [])
        self.assertTrue(native_locations)
        self.assertIn("LocalMachine", native_locations[0])
        self.assertEqual(runtime, [])


if __name__ == "__main__":
    unittest.main()
