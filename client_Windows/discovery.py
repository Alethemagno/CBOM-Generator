#!/usr/bin/env python3

import argparse
import base64
import os
import subprocess
import sys
import hashlib
import json
import platform
import re
import socket
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, NameOID


# CONFIGURATION

SCHEMA_VERSION = "1.0"
DISCOVERY_MODULE = "cbom-discovery"

CERTIFICATE_EXTENSIONS = {
    ".pem",
    ".crt",
    ".cer",
    ".der",
}

# Temporary test-fixture support. These JSON files are NOT treated as
# certificates; they are liboqs-generated PQC cryptographic-artifact
# fixtures used to exercise the discovery -> CBOM pipeline.
PQC_JSON_EXTENSIONS = {".json"}

HOSTNAME = socket.gethostname()
# In a PyInstaller build, keep outputs beside the executable by default; an
# explicit environment variable allows managed deployments to choose a writable directory.
PROJECT_DIR = Path(os.environ.get("CBOM_OUTPUT_DIR") or (
    Path(sys.executable).resolve().parent if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent
))
OBSERVATIONS_DIR = PROJECT_DIR / "observations"
DISCOVERIES_DIR = PROJECT_DIR / "discoveries"



def normalize_process_name(process_text):
    """Extract a stable executable/process label from ss process metadata."""
    text = str(process_text or "").strip()
    match = re.search(r'users:\(\("([^"\\]+)"', text)
    if match:
        return match.group(1)
    if not text or text.lower() == "unknown":
        return "unknown-process"
    return text.split(",", 1)[0].strip() or "unknown-process"


def load_observations():
    """Load all saved observation JSON files from the project observations folder."""
    loaded = []
    if not OBSERVATIONS_DIR.exists():
        return loaded
    for file_path in sorted(OBSERVATIONS_DIR.glob("*.json")):
        try:
            data = json.loads(file_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                loaded.append((file_path.name, data))
        except (OSError, json.JSONDecodeError):
            print(f"Skipping unreadable observation file: {file_path}")
    return loaded


def normalize_fingerprint(value):
    if not isinstance(value, str):
        return ""
    return re.sub(r"[^0-9a-f]", "", value.lower())


def correlate_observations(certificate_records, observation_files):
    """Normalize filesystem/configuration/TLS findings into evidence records."""
    evidence = []
    by_fingerprint = {}
    config_findings = []
    listeners_by_key = {}
    generated_at = datetime.now(timezone.utc).isoformat()

    for filename, observation in observation_files:
        observed_at = observation.get("observed_at") or generated_at
        for item in observation.get("tls_observations", []):
            tls = item.get("tls", {})
            fp = normalize_fingerprint(tls.get("fingerprint_colon") or tls.get("fingerprint"))
            if fp:
                by_fingerprint.setdefault(fp, []).append({
                    "observation_file": filename, "observed_at": observed_at,
                    "endpoint": item.get("endpoint"), "process": item.get("process"),
                    "pid": item.get("pid"), "fingerprint": fp,
                    "tls_version": tls.get("tls_version"), "cipher": tls.get("cipher"),
                    "server_hostname": tls.get("server_hostname"),
                    "matching_config": item.get("matching_config"),
                })
        for finding in observation.get("configuration_findings", []):
            config_findings.append({**finding, "observation_file": filename, "observed_at": observed_at})
        # Older Nginx-only records are also configuration evidence.
        for finding in observation.get("nginx_config_findings", []):
            if finding.get("certificate_path") and finding.get("certificate_path") != "(not specified)":
                config_findings.append({
                    "config_file": finding.get("config_file"), "line": None,
                    "directive": "ssl_certificate", "certificate_path": finding.get("certificate_path"),
                    "server_names": finding.get("server_names"), "listen": finding.get("listen"),
                    "observation_file": filename, "observed_at": observed_at,
                })

    for record in certificate_records:
        cert = record.get("certificate", {})
        fp_obj = cert.get("fingerprint", {})
        fp = normalize_fingerprint(fp_obj.get("value") if isinstance(fp_obj, dict) else fp_obj)
        cert_paths = [str(p) for p in record.get("discovery", {}).get("certificate_paths", [])]
        runtime = by_fingerprint.get(fp, []) if fp else []
        config_matches = []
        for finding in config_findings:
            ref_path = str(finding.get("certificate_path", ""))
            if not ref_path:
                continue
            normalized_ref = str(Path(ref_path).expanduser())
            if ref_path in cert_paths or normalized_ref in cert_paths or any(Path(p).name == Path(ref_path).name for p in cert_paths):
                config_matches.append(finding)
        record["observation"] = {
            "status": "observed" if runtime else ("configured" if config_matches else "available"),
            "runtime_evidence": runtime, "configuration_evidence": config_matches,
        }
        asset_ref = record.get("asset_id", "")
        for path in cert_paths:
            evidence.append({
                "evidence_id": "ev-available-" + hashlib.sha256((asset_ref + path).encode()).hexdigest()[:16],
                "type": "filesystem_certificate", "status": "available",
                "observed_at": generated_at, "method": "filesystem_scan",
                "asset_ref": asset_ref, "source": {"collector": "discovery", "path": path},
                "details": {"fingerprint": fp},
            })
        for index, finding in enumerate(config_matches):
            evidence.append({
                "evidence_id": "ev-config-" + hashlib.sha256(json.dumps([asset_ref, finding], sort_keys=True).encode()).hexdigest()[:16],
                "type": "configuration_reference", "status": "configured",
                "observed_at": finding.get("observed_at") or generated_at,
                "method": "configuration_scan", "asset_ref": asset_ref,
                "source": {"collector": "observation", "file": finding.get("config_file"), "path": finding.get("certificate_path"), **({"line": finding.get("line")} if isinstance(finding.get("line"), int) else {})},
                "details": {"directive": finding.get("directive"), "server_names": finding.get("server_names"), "listen": finding.get("listen")},
            })
        # Preserve the concrete local locations resolved by Observation as
        # first-class evidence attached to the certificate asset.
        for index, location in enumerate(record.get("discovery", {}).get("observation_locations", []) or []):
            evidence.append({
                "evidence_id": "ev-cert-location-" + hashlib.sha256(
                    json.dumps([asset_ref, location], sort_keys=True, default=str).encode()
                ).hexdigest()[:16],
                "type": "certificate_location",
                "status": "located",
                "observed_at": generated_at,
                "method": "certificate_location_resolution",
                "asset_ref": asset_ref,
                "source": {
                    "collector": "discovery" if location.get("discovery_method") == "windows_certificate_store_scan" else "observation",
                    "path": location.get("path"),
                    "store": location.get("store"),
                },
                "details": dict(location),
            })
        for index, item in enumerate(runtime):
            endpoint = item.get("endpoint") or {}
            evidence.append({
                "evidence_id": "ev-tls-" + hashlib.sha256(json.dumps([asset_ref, item], sort_keys=True, default=str).encode()).hexdigest()[:16],
                "type": "tls_observation", "status": "observed",
                "observed_at": item.get("observed_at") or generated_at,
                "method": "active_probe", "asset_ref": asset_ref,
                "source": {"collector": "observation", "file": item.get("observation_file"), "process": item.get("process"), "pid": item.get("pid")},
                "details": {"endpoint": item.get("endpoint"), "tls_version": item.get("tls_version"), "cipher": item.get("cipher"), "server_hostname": item.get("server_hostname"), "fingerprint": fp},
            })
    return certificate_records, evidence, config_findings, by_fingerprint


# SEARCH PATHS

def get_default_search_paths():
    """
    Return platform-specific default certificate locations.

    For Windows, we use a controlled test directory because
    Windows certificates are commonly stored in the Windows
    Certificate Store rather than as normal filesystem files.
    """

    system = platform.system()

    if system == "Windows":
        # Keep the historical test-fixture location, and include a small set of
        # common application certificate/configuration directories. Certificate
        # stores are queried separately through the native Windows provider.
        return [
            Path.home() / "Documents" / "certificate_test",
            Path(r"C:\ProgramData\nginx"),
            Path(r"C:\nginx\conf"),
            Path(r"C:\Apache24\conf"),
            Path(r"C:\ProgramData\Apache Software Foundation"),
            Path(r"C:\ProgramData\OpenSSL"),
        ]

    elif system == "Linux":

        return [
            # System trust stores. These are intentionally scanned so
            # the collector has complete visibility of the host, but
            # root trust anchors are filtered by the CBOM generator.
            Path("/etc/ssl"),
            Path("/etc/pki"),
            Path("/usr/local/share/ca-certificates"),
            Path("/etc/ca-certificates"),

            # Common application/service certificate locations. These
            # are useful for finding certificates that can actually be
            # managed by the host/application owner. Non-existent paths
            # are harmless: discover_certificates() reports and skips them.
            Path("/etc/letsencrypt"),
            Path("/etc/nginx"),
            Path("/etc/apache2"),
            Path("/etc/haproxy"),
            Path("/etc/postfix"),
            Path("/etc/dovecot"),
            Path("/usr/local/etc"),
        ]

    return []


# CERTIFICATE PARSING

def load_certificates(data: bytes):
    """
    Attempt to load one or more X.509 certificates.

    PEM files may contain multiple certificates, such as
    certificate bundles or certificate chains.

    DER files normally contain a single certificate.

    Returns:
        list of (certificate, encoding) tuples
    """

    certificates = []

    # --------------------------------------------------------
    # PEM CERTIFICATES / BUNDLES
    # --------------------------------------------------------

    pem_blocks = re.findall(
        b"-----BEGIN CERTIFICATE-----.*?"
        b"-----END CERTIFICATE-----",
        data,
        re.DOTALL,
    )

    for pem_block in pem_blocks:

        try:

            certificate = (
                x509.load_pem_x509_certificate(
                    pem_block
                )
            )

            certificates.append(
                (certificate, "PEM")
            )

        except ValueError:

            continue

    # If PEM certificates were found, return them.
    if certificates:
        return certificates

    # --------------------------------------------------------
    # DER CERTIFICATE
    # --------------------------------------------------------

    try:

        certificate = (
            x509.load_der_x509_certificate(
                data
            )
        )

        certificates.append(
            (certificate, "DER")
        )

    except ValueError:

        pass

    return certificates


# FIELD EXTRACTION

def get_certificate_identity(certificate):
    """Extract the X.509 subject and issuer distinguished names."""

    return {
        "subject_name": certificate.subject.rfc4514_string(),
        "common_name": next((attribute.value for attribute in certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME) if attribute.value), None),
        "issuer_name": certificate.issuer.rfc4514_string(),
    }


def get_public_key_info(certificate):
    """
    Extract allowlisted public-key information.
    """

    try:
        public_key = certificate.public_key()
    except (ValueError, TypeError) as exc:
        # Some certificates in Windows stores use public-key encodings that
        # the installed cryptography backend cannot parse. Preserve the
        # certificate metadata and allow the rest of Discovery to continue.
        print(
            "Warning: could not parse certificate public key; "
            f"recording key algorithm as Unknown ({type(exc).__name__})."
        )
        return {
            "algorithm": "Unknown",
            "key_size": None,
            "curve": None,
        }

    algorithm = public_key.__class__.__name__

    key_size = getattr(
        public_key,
        "key_size",
        None,
    )

    curve = None

    if hasattr(public_key, "curve"):
        curve = public_key.curve.name

    return {
        "algorithm": algorithm,
        "key_size": key_size,
        "curve": curve,
    }


def get_signature_info(certificate):
    """
    Extract certificate signature information.
    """

    signature_algorithm = None
    signature_hash = None

    try:

        signature_algorithm = (
            certificate.signature_algorithm_oid._name
        )

    except Exception:

        pass

    try:

        hash_algorithm = (
            certificate.signature_hash_algorithm
        )

        if hash_algorithm is not None:

            signature_hash = (
                hash_algorithm.name.upper()
            )

    except Exception:

        pass

    return {
        "algorithm": signature_algorithm,
        "hash": signature_hash,
    }


def get_basic_constraints(certificate):
    """Extract X.509 Basic Constraints information if present."""

    try:
        basic_constraints = (
            certificate.extensions
            .get_extension_for_oid(
                ExtensionOID.BASIC_CONSTRAINTS
            )
            .value
        )
    except x509.ExtensionNotFound:
        return {
            "ca": False,
            "path_length": None,
        }

    return {
        "ca": bool(basic_constraints.ca),
        "path_length": basic_constraints.path_length,
    }


def is_self_signed(certificate):
    """Return whether the certificate has the same subject and issuer."""

    return certificate.subject == certificate.issuer


def get_key_usage(certificate):
    """
    Extract key usage extension if present.
    """

    try:

        key_usage = (
            certificate.extensions
            .get_extension_for_oid(
                ExtensionOID.KEY_USAGE
            )
            .value
        )

    except x509.ExtensionNotFound:

        return []

    usages = []

    if key_usage.digital_signature:

        usages.append(
            "digitalSignature"
        )

    if key_usage.content_commitment:

        usages.append(
            "contentCommitment"
        )

    if key_usage.key_encipherment:

        usages.append(
            "keyEncipherment"
        )

    if key_usage.data_encipherment:

        usages.append(
            "dataEncipherment"
        )

    if key_usage.key_agreement:

        usages.append(
            "keyAgreement"
        )

    if key_usage.key_cert_sign:

        usages.append(
            "keyCertSign"
        )

    if key_usage.crl_sign:

        usages.append(
            "cRLSign"
        )

    return usages


def get_validity(certificate):
    """
    Extract certificate validity period.
    """

    return {
        "not_before": (
            certificate.not_valid_before_utc.isoformat()
        ),

        "not_after": (
            certificate.not_valid_after_utc.isoformat()
        ),
    }


def get_certificate_fingerprint(certificate):
    """
    Generate a SHA-256 fingerprint for the certificate.

    The fingerprint is used to identify identical certificates
    discovered in multiple filesystem locations.
    """

    fingerprint = certificate.fingerprint(
        hashes.SHA256()
    )

    return {
        "algorithm": "SHA-256",
        "value": fingerprint.hex().upper(),
    }


# DISCOVERY RECORD

def create_record(
    certificate,
    certificate_path,
    fingerprint,
):
    """
    Create a privacy-controlled discovery record.

    Each unique certificate is represented by one record.
    Multiple discovery locations are stored in
    discovery.certificate_paths.
    """

    return {
        "asset_id": "cert-" + re.sub(r"[^0-9a-f]", "", fingerprint.get("value", "").lower())[:32],

        "certificate": {
            "type": "X.509",

            "version": (
                certificate.version.name
            ),

            "fingerprint": fingerprint,

            "validity": (
                get_validity(certificate)
            ),

            "subject_name": (
                certificate.subject.rfc4514_string()
            ),

            "common_name": next((attribute.value for attribute in certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME) if attribute.value), None),

            "issuer_name": (
                certificate.issuer.rfc4514_string()
            ),

            "basic_constraints": (
                get_basic_constraints(certificate)
            ),

            "self_signed": (
                is_self_signed(certificate)
            ),

            "serial_number": format(
                certificate.serial_number,
                "X",
            ),
        },

        "public_key": (
            get_public_key_info(certificate)
        ),

        "signature": (
            get_signature_info(certificate)
        ),

        "key_usage": (
            get_key_usage(certificate)
        ),

        "discovery": {
            "source_type": "filesystem",

            "certificate_paths": [
                str(certificate_path)
            ],
        },
    }


# PQC JSON TEST FIXTURES

def load_pqc_json_record(file_path):
    """
    Load one liboqs-generated PQC test fixture.

    This is intentionally limited to the temporary test-fixture format
    produced by generate_test_certificates_pqc_wsl_to_windows.py. The
    discovery layer extracts metadata only and never copies private keys,
    signatures, ciphertexts, or shared secrets into the discovery output.
    """

    try:
        with file_path.open("r", encoding="utf-8") as file:
            data = json.load(file)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None

    if not data.get("test_fixture"):
        return None

    asset_type = data.get("asset_type")
    if asset_type not in {"pqc-signature", "pqc-kem"}:
        return None

    algorithm = data.get("algorithm")
    if not algorithm:
        return None

    public_key_b64 = data.get("public_key_b64")
    if not public_key_b64:
        return None

    try:
        import base64
        public_key_size = len(base64.b64decode(public_key_b64, validate=True))
    except (ValueError, TypeError):
        return None

    record = {
        "asset_id": f"pqc-{uuid.uuid4()}",
        "artifact": {
            "type": asset_type,
            "format": "JSON",
            "algorithm": algorithm,
            "operation": data.get("operation"),
            "public_key_size": public_key_size,
            "generated_at": data.get("generated_at"),
        },
        "public_key": {
            "algorithm": algorithm,
            "key_size": None,
            "curve": None,
            "encoding": "base64",
            "size_bytes": public_key_size,
        },
        "discovery": {
            "source_type": "filesystem",
            "artifact_paths": [str(file_path)],
        },
    }

    if asset_type == "pqc-signature":
        signature_b64 = data.get("signature_b64")
        signature_size = None
        if signature_b64:
            try:
                import base64
                signature_size = len(base64.b64decode(signature_b64, validate=True))
            except (ValueError, TypeError):
                pass
        record["signature"] = {
            "algorithm": algorithm,
            "hash": None,
            "size_bytes": signature_size,
            "verified": bool(data.get("signature_verified")),
        }

    elif asset_type == "pqc-kem":
        ciphertext_b64 = data.get("ciphertext_b64")
        ciphertext_size = None
        if ciphertext_b64:
            try:
                import base64
                ciphertext_size = len(base64.b64decode(ciphertext_b64, validate=True))
            except (ValueError, TypeError):
                pass
        record["kem"] = {
            "algorithm": algorithm,
            "ciphertext_size_bytes": ciphertext_size,
            "decapsulation_verified": bool(data.get("decapsulation_verified")),
        }

    return record


def discover_pqc_json(search_paths):
    """Discover supported PQC JSON test fixtures recursively."""

    records = []

    for search_path in search_paths:
        path = Path(search_path)
        if not path.exists():
            continue

        try:
            for file_path in path.rglob("*"):
                if not file_path.is_file():
                    continue
                if file_path.suffix.lower() not in PQC_JSON_EXTENSIONS:
                    continue

                record = load_pqc_json_record(file_path)
                if record:
                    records.append(record)
        except (PermissionError, OSError):
            continue

    return records


# FILESYSTEM DISCOVERY

def discover_certificates(search_paths):
    """
    Search directories recursively for likely certificate files.

    Certificates are deduplicated using their SHA-256
    fingerprint.

    If the same certificate is discovered in multiple files,
    symbolic links, bundles, or certificate chains, all
    locations are preserved in certificate_paths.
    """

    records_by_fingerprint = {}

    for search_path in search_paths:

        path = Path(search_path)

        if not path.exists():

            print(
                f"Path does not exist: {path}"
            )

            continue

        print(
            f"Scanning: {path}"
        )

        try:

            for file_path in path.rglob("*"):

                if not file_path.is_file():

                    continue

                # Only attempt files with likely certificate
                # extensions.
                if (
                    file_path.suffix.lower()
                    not in CERTIFICATE_EXTENSIONS
                ):

                    continue

                try:

                    data = file_path.read_bytes()

                except (
                    PermissionError,
                    OSError,
                ):

                    print(
                        f"Could not read: "
                        f"{file_path}"
                    )

                    continue

                certificates = (
                    load_certificates(data)
                )

                if not certificates:

                    continue

                for certificate, encoding in certificates:

                    fingerprint = (
                        get_certificate_fingerprint(
                            certificate
                        )
                    )

                    fingerprint_value = (
                        fingerprint["value"]
                    )

                    # ------------------------------------------------
                    # NEW CERTIFICATE
                    # ------------------------------------------------

                    if (
                        fingerprint_value
                        not in records_by_fingerprint
                    ):

                        record = create_record(
                            certificate,
                            file_path,
                            fingerprint,
                        )

                        records_by_fingerprint[
                            fingerprint_value
                        ] = record

                    # ------------------------------------------------
                    # EXISTING CERTIFICATE
                    # ------------------------------------------------

                    else:

                        record = (
                            records_by_fingerprint[
                                fingerprint_value
                            ]
                        )

                        certificate_path = (
                            str(file_path)
                        )

                        certificate_paths = (
                            record["discovery"][
                                "certificate_paths"
                            ]
                        )

                        if (
                            certificate_path
                            not in certificate_paths
                        ):

                            certificate_paths.append(
                                certificate_path
                            )

        except (
            PermissionError,
            OSError,
        ):

            print(
                f"Could not scan directory: "
                f"{path}"
            )

    return list(
        records_by_fingerprint.values()
    )


def discover_windows_certificate_store():
    '''Collect public certificates from Windows stores; never export private keys.'''
    if platform.system() != "Windows":
        return []

    script = r'''$stores = @(
  'Cert:\CurrentUser\My', 'Cert:\CurrentUser\Root', 'Cert:\CurrentUser\CA',
  'Cert:\LocalMachine\My', 'Cert:\LocalMachine\Root', 'Cert:\LocalMachine\CA'
)
$items = @()
foreach ($store in $stores) {
  try {
    Get-ChildItem -Path $store -ErrorAction Stop | ForEach-Object {
      try {
        $der = $_.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
        $items += [pscustomobject]@{
          store = $store
          thumbprint = $_.Thumbprint
          friendly_name = $_.FriendlyName
          subject = $_.Subject
          has_private_key = [bool]$_.HasPrivateKey
          der_b64 = [Convert]::ToBase64String($der)
        }
      } catch {}
    }
  } catch {}
}
ConvertTo-Json -InputObject @($items) -Depth 4 -Compress
'''
    commands = [
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        ["pwsh.exe", "-NoProfile", "-NonInteractive", "-Command", script],
    ]
    output = ""
    for command in commands:
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=90, check=False)
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            continue
        if result.returncode == 0 and result.stdout.strip():
            output = result.stdout.strip()
            break
    if not output:
        print("Warning: Windows certificate stores could not be queried. No store certificates were added.")
        return []

    try:
        payload = json.loads(output)
    except json.JSONDecodeError:
        print("Warning: Windows certificate-store query returned invalid JSON.")
        return []
    if isinstance(payload, dict):
        payload = [payload]

    records_by_fingerprint = {}
    for item in payload if isinstance(payload, list) else []:
        try:
            der = base64.b64decode(item["der_b64"], validate=True)
            cert = x509.load_der_x509_certificate(der)
        except (KeyError, TypeError, ValueError):
            continue
        fingerprint = get_certificate_fingerprint(cert)
        fp_value = fingerprint["value"]
        store_path = f"WindowsCertStore:{item.get('store', 'Unknown')}\\{item.get('thumbprint', fp_value)}"
        store_location = {
            "type": "windows_certificate_store",
            "path": store_path,
            "store": item.get("store"),
            "thumbprint": item.get("thumbprint"),
            "friendly_name": item.get("friendly_name"),
            "subject": item.get("subject"),
            "has_private_key": bool(item.get("has_private_key")),
            "discovery_method": "windows_certificate_store_scan",
        }
        if fp_value in records_by_fingerprint:
            record = records_by_fingerprint[fp_value]
            locations = record["discovery"].setdefault("observation_locations", [])
            if store_location not in locations:
                locations.append(store_location)
            friendly_name = str(item.get("friendly_name") or "").strip()
            if friendly_name and not record.get("certificate", {}).get("friendly_name"):
                record["certificate"]["friendly_name"] = friendly_name
            continue
        try:
            record = create_record(cert, store_path, fingerprint)
        except Exception as exc:
            # A malformed or unsupported certificate should not abort the
            # entire Windows Certificate Store scan.
            print(
                "Warning: skipping certificate from "
                f"{item.get('store', 'Unknown')} "
                f"(thumbprint {item.get('thumbprint', 'Unknown')}): "
                f"{type(exc).__name__}: {exc}"
            )
            continue
        record["discovery"]["source_type"] = "windows_certificate_store"
        friendly_name = str(item.get("friendly_name") or "").strip()
        if friendly_name:
            record["certificate"]["friendly_name"] = friendly_name
        record["discovery"]["certificate_paths"] = []
        record["discovery"]["observation_locations"] = [store_location]
        record["discovery"]["store"] = item.get("store")
        record["discovery"]["has_private_key"] = bool(item.get("has_private_key"))
        records_by_fingerprint[fp_value] = record
    return list(records_by_fingerprint.values())


def merge_certificate_records(*groups):
    """Merge by SHA-256 while retaining paths and all source provenance."""
    merged = {}
    for group in groups:
        for record in group:
            fp_obj = record.get("certificate", {}).get("fingerprint", {})
            fp = normalize_fingerprint(fp_obj.get("value") if isinstance(fp_obj, dict) else fp_obj)
            if not fp:
                continue
            if fp not in merged:
                merged[fp] = record
                continue
            existing = merged[fp]
            target = existing.setdefault("discovery", {})
            incoming = record.get("discovery", {}) or {}
            for key in ("certificate_paths", "observation_locations", "observation_sources"):
                values = target.setdefault(key, [])
                for value in incoming.get(key, []) or []:
                    if value not in values:
                        values.append(value)
            if incoming.get("source_type"):
                sources = target.setdefault("sources", [])
                source = {
                    "source_type": incoming.get("source_type"),
                    "store": incoming.get("store"),
                    "has_private_key": incoming.get("has_private_key"),
                }
                if source not in sources:
                    sources.append(source)
            if incoming.get("source_type") == "observation_tls":
                target["observation_tls"] = True
            if incoming.get("source_type") == "windows_certificate_store":
                target.setdefault("store", incoming.get("store"))
                target.setdefault("has_private_key", bool(incoming.get("has_private_key")))
    return list(merged.values())

def discover_observation_certificates(observation_files):
    """Import certificate DER and resolved locations emitted by Observation."""
    records = []
    for filename, observation in observation_files:
        for item in observation.get("related_certificates", []) or []:
            try:
                der = base64.b64decode(item["certificate_der_b64"], validate=True)
                cert = x509.load_der_x509_certificate(der)
            except (KeyError, TypeError, ValueError):
                print(f"Skipping invalid related certificate in observation: {filename}")
                continue
            fingerprint = get_certificate_fingerprint(cert)
            expected = normalize_fingerprint((item.get("fingerprint") or {}).get("value", ""))
            actual = normalize_fingerprint(fingerprint.get("value", ""))
            if not actual or (expected and expected != actual):
                print(f"Skipping fingerprint-mismatched related certificate in observation: {filename}")
                continue
            locations = [location for location in (item.get("locations", []) or [])
                         if isinstance(location, dict)]
            # Only filesystem paths belong in certificate_paths. Native store
            # identifiers remain structured observation_locations.
            paths = [str(location.get("path")) for location in locations
                     if location.get("type") == "filesystem" and location.get("path")]
            seed_path = paths[0] if paths else f"ObservationTLS:{actual}"
            try:
                record = create_record(cert, seed_path, fingerprint)
            except Exception as exc:
                print(f"Skipping related certificate from {filename}: {type(exc).__name__}: {exc}")
                continue
            record["discovery"]["source_type"] = "observation_tls"
            record["discovery"]["certificate_paths"] = paths
            record["discovery"]["observation_locations"] = locations
            record["discovery"]["observation_sources"] = [{
                "observation_file": filename,
                "observation_id": observation.get("observation_id"),
                "observed_at": observation.get("observed_at"),
            }]
            # Preserve store-specific metadata where Observation found a native store entry.
            for location in locations:
                if location.get("type") == "windows_certificate_store":
                    record["discovery"]["store"] = location.get("store")
                    record["discovery"]["has_private_key"] = bool(location.get("has_private_key"))
                    friendly_name = str(location.get("friendly_name") or "").strip()
                    if friendly_name:
                        record["certificate"]["friendly_name"] = friendly_name
                    break
            records.append(record)
    return records


# COMMAND LINE

def parse_arguments():

    parser = argparse.ArgumentParser(
        description=(
            "Discover X.509 certificates and PQC test artifacts "
            "and export sanitized metadata."
        )
    )

    parser.add_argument(
        "--path",
        action="append",
        help=(
            "Directory to scan for certificates. "
            "Can be specified multiple times."
        ),
    )

    return parser.parse_args()


# OUTPUT

def main():

    args = parse_arguments()

    # Explicit paths extend the platform defaults; they do not silently
    # disable the standard certificate search locations.
    search_paths = list(get_default_search_paths())
    for path_text in args.path or []:
        candidate = Path(path_text).expanduser()
        if candidate not in search_paths:
            search_paths.append(candidate)

    if not search_paths:

        print(
            "No search paths configured "
            "for this operating system."
        )

        return

    certificate_records = discover_certificates(
        search_paths
    )
    if platform.system() == "Windows":
        store_records = discover_windows_certificate_store()
        certificate_records = merge_certificate_records(certificate_records, store_records)
        print(f"Windows certificate-store certificates added: {len(store_records)}")

    pqc_records = discover_pqc_json(
        search_paths
    )

    observation_files = load_observations()
    observation_certificate_records = discover_observation_certificates(observation_files)
    certificate_records = merge_certificate_records(certificate_records, observation_certificate_records)
    print(f"Related certificates imported from Observation: {len(observation_certificate_records)}")
    certificate_records, evidence, config_findings, by_fingerprint = correlate_observations(
        certificate_records, observation_files
    )

    generated_at = datetime.now(timezone.utc).isoformat()
    hostname = HOSTNAME
    os_name = platform.system()
    os_version = platform.release()
    applications_by_name = {}
    endpoints = []
    protocols_by_name = {}
    for filename, observation in observation_files:
        observed_at = observation.get("observed_at") or generated_at
        for listener in observation.get("listeners", []):
            process_text = str(listener.get("process") or "Unknown")
            process_name = normalize_process_name(process_text)
            app_id = "app-" + hashlib.sha256(process_name.lower().encode()).hexdigest()[:16]
            applications_by_name.setdefault(process_name, {
                "application_id": app_id, "name": process_name, "version": None,
                "processes": [process_text], "executable_path": None, "evidence_refs": [],
            })
            try:
                port = int(listener.get("port"))
            except (TypeError, ValueError):
                continue
            proto = str(listener.get("protocol", "unknown")).lower()
            transport = "udp" if "udp" in proto else "tcp" if "tcp" in proto else "unknown"
            endpoint_id = "ep-" + hashlib.sha256(f"{hostname}|{transport}|{listener.get('host')}|{port}|{process_text}".encode()).hexdigest()[:16]
            tls_matches = []
            for tls_item in by_fingerprint.values():
                for tls in tls_item:
                    endpoint = str(tls.get("endpoint") or "")
                    if endpoint and endpoint.rsplit(":", 1)[-1].rstrip("]").isdigit() and int(endpoint.rsplit(":", 1)[-1].rstrip("]")) == port:
                        tls_matches.append(tls)
            tls_info = {"enabled": bool(tls_matches)}
            if tls_matches:
                tls_info.update({"versions": sorted({str(x.get('tls_version')) for x in tls_matches if x.get('tls_version')}),
                                 "cipher": tls_matches[0].get("cipher"),
                                 "server_name": tls_matches[0].get("server_hostname"),
                                 "certificate_fingerprint": normalize_fingerprint(tls_matches[0].get("fingerprint", ""))})
            endpoint_evidence = []
            evidence_id = "ev-listener-" + hashlib.sha256(f"{filename}|{endpoint_id}".encode()).hexdigest()[:16]
            evidence.append({"evidence_id": evidence_id, "type": "listener", "status": "observed",
                             "observed_at": observed_at, "method": "process_inspection",
                             "endpoint_ref": endpoint_id, "source": {"collector": "observation", "file": filename, "process": process_text},
                             "source_ref": {"file": filename, "json_pointer": "/listeners"},
                             "details": {"protocol": transport, "address": listener.get("address"), "port": port}})
            endpoint_evidence.append(evidence_id)
            # Preserve TLS-specific observation as its own auditable evidence record.
            for tls_item in tls_matches:
                tls_evidence_id = "ev-tls-" + hashlib.sha256(
                    f"{filename}|{endpoint_id}|{tls_item.get('fingerprint','')}|{tls_item.get('tls_version','')}".encode()
                ).hexdigest()[:16]
                tls_details = {
                    "tls_version": tls_item.get("tls_version"),
                    "cipher": tls_item.get("cipher"),
                    "server_hostname": tls_item.get("server_hostname"),
                    "certificate_fingerprint": tls_item.get("fingerprint"),
                    "matching_config": tls_item.get("matching_config"),
                }
                evidence.append({
                    "evidence_id": tls_evidence_id, "type": "tls_observation", "status": "observed",
                    "observed_at": tls_item.get("observed_at") or observed_at,
                    "method": "tls_probe", "endpoint_ref": endpoint_id,
                    "source": {"collector": "observation", "file": tls_item.get("observation_file", filename), "process": process_text},
                    "source_ref": {"file": tls_item.get("observation_file", filename), "json_pointer": "/tls_observations"},
                    "details": tls_details,
                })
                endpoint_evidence.append(tls_evidence_id)
            endpoints.append({"endpoint_id": endpoint_id, "host": listener.get("host"),
                              "address": listener.get("address"), "port": port, "transport": transport,
                              "service": process_name, "application_ref": app_id, "process": process_text,
                              "tls": tls_info, "evidence_refs": endpoint_evidence})
            protocols_by_name.setdefault(transport.upper(), {"protocol_id": "proto-" + transport, "name": transport.upper(), "endpoint_refs": [], "evidence_refs": []})
            protocols_by_name[transport.upper()]["endpoint_refs"].append(endpoint_id)
            protocols_by_name[transport.upper()]["evidence_refs"].append(evidence_id)

    # Preserve configuration findings as traceable evidence (configuration is not proof of runtime use).
    for filename, observation in observation_files:
        observed_at = observation.get("observed_at") or generated_at
        for idx, finding in enumerate(observation.get("configuration_findings", [])):
            eid = "ev-config-" + hashlib.sha256(
                f"{filename}|{idx}|{finding.get('config_file')}|{finding.get('certificate_path')}".encode()
            ).hexdigest()[:16]
            evidence.append({
                "evidence_id": eid, "type": "certificate_configuration_reference", "status": "configured",
                "observed_at": observed_at, "method": "configuration_scan",
                "source": {"collector": "observation", "file": filename},
                "source_ref": {"file": filename, "json_pointer": "/configuration_findings"},
                "details": dict(finding),
            })
        for idx, finding in enumerate(observation.get("nginx_config_findings", [])):
            eid = "ev-nginx-config-" + hashlib.sha256(
                f"{filename}|{idx}|{finding.get('config_file')}|{finding.get('certificate_path')}".encode()
            ).hexdigest()[:16]
            evidence.append({
                "evidence_id": eid, "type": "nginx_certificate_configuration", "status": "configured",
                "observed_at": observed_at, "method": "nginx_configuration_scan",
                "source": {"collector": "observation", "file": filename},
                "source_ref": {"file": filename, "json_pointer": "/nginx_config_findings"},
                "details": dict(finding),
            })

    # Evidence links are attached to applications where the source process matches.
    for app in applications_by_name.values():
        app["evidence_refs"] = [e["evidence_id"] for e in evidence if e.get("source", {}).get("process") in app["processes"]]

    # Algorithm inventory is limited to algorithms directly supported by discovered certificate metadata.
    algorithms_by_name = {}
    for record in certificate_records:
        for algo_name, primitive in ((record.get("public_key", {}).get("algorithm"), "pke"),
                                     (record.get("signature", {}).get("algorithm"), "signature")):
            if not algo_name:
                continue
            aid = "alg-" + hashlib.sha256(str(algo_name).lower().encode()).hexdigest()[:16]
            algorithms_by_name.setdefault(str(algo_name), {"algorithm_id": aid, "name": str(algo_name), "primitive": primitive, "parameters": {}, "evidence_refs": []})
    for record in certificate_records:
        fp = normalize_fingerprint(record.get("certificate", {}).get("fingerprint", {}).get("value", ""))
        for name, algorithm in algorithms_by_name.items():
            if name in (record.get("public_key", {}).get("algorithm"), record.get("signature", {}).get("algorithm")):
                algorithm["evidence_refs"].extend(e["evidence_id"] for e in evidence if e.get("asset_ref") == record.get("asset_id"))

    output = {
        "schema_version": SCHEMA_VERSION, "generated_at": generated_at,
        "collector": {"name": "observation", "version": "1.0"},
        "host": {"host_id": "host-" + hashlib.sha256(hostname.lower().encode()).hexdigest()[:16],
                 "hostname": hostname, "operating_system": {"name": os_name, "version": os_version, "family": os_name.lower(), "architecture": platform.machine()}},
        # Retain hostname for compatibility with existing CBOM generator versions.
        "hostname": hostname, "certificates": certificate_records,
        "applications": list(applications_by_name.values()), "endpoints": endpoints,
        "algorithms": list(algorithms_by_name.values()), "protocols": list(protocols_by_name.values()),
        "crypto_libraries": [], "pqc_artifacts": pqc_records, "evidence": evidence,
        "observations_loaded": [name for name, _ in observation_files],
        "observation_sources": [
            {
                "file": name,
                "observation_id": data.get("observation_id"),
                "hostname": data.get("hostname"),
                "observed_at": data.get("observed_at"),
                "counts": {
                    "listeners": len(data.get("listeners", [])),
                    "tls_observations": len(data.get("tls_observations", [])),
                    "configuration_findings": len(data.get("configuration_findings", [])),
                    "nginx_config_findings": len(data.get("nginx_config_findings", [])),
                    "related_certificates": len(data.get("related_certificates", [])),
                },
            }
            for name, data in observation_files
        ],
    }

    DISCOVERIES_DIR.mkdir(parents=True, exist_ok=True)
    output_file = DISCOVERIES_DIR / f"discovery_{HOSTNAME}.json"

    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(output, file, indent=2)

    print()

    print(
        "Discovery complete."
    )

    certificate_count = len(certificate_records)
    pqc_count = len(pqc_records)
    total_count = certificate_count + pqc_count

    print(
        f"X.509 certificates available: {certificate_count}"
    )
    print(
        f"PQC artifacts found: {pqc_count}"
    )
    print(
        f"Total cryptographic artifacts: {total_count}"
    )

    print(f"Output written to: {output_file}")


if __name__ == "__main__":
    main()