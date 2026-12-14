#!/usr/bin/env python3

import argparse
import json
import sys
import uuid

from datetime import datetime, timezone
from pathlib import Path


# CONFIGURATION

CYCLONEDX_SPEC_VERSION = "1.7"

GENERATOR_NAME = "CBOM Generator"
GENERATOR_VERSION = "0.1"

PROPERTY_NAMESPACE = "org.cbom-generator"

PROJECT_ROOT = Path(__file__).resolve().parents[2]

PQC_ARTIFACT_TYPES = {"pqc-signature", "pqc-kem"}

# NIST security-strength categories for standardized PQC parameter sets.
# 0 means no NIST category is assigned by this generator.
NIST_PQC_LEVELS = {
    "ML-DSA-44": 2,
    "ML-DSA-65": 3,
    "ML-DSA-87": 5,
    "SLH-DSA-SHA2-128s": 1,
    "SLH-DSA-SHA2-192s": 3,
    "SLH-DSA-SHA2-256s": 5,
    "SLH-DSA-SHAKE-128s": 1,
    "SLH-DSA-SHAKE-192s": 3,
    "SLH-DSA-SHAKE-256s": 5,
    "ML-KEM-512": 1,
    "ML-KEM-768": 3,
    "ML-KEM-1024": 5,
}


# COMMAND LINE

def parse_arguments():
    parser = argparse.ArgumentParser(
        description=(
            "Generate a deterministic CycloneDX 1.7 CBOM from "
            "certificate discovery JSON."
        )
    )

    parser.add_argument(
        "discovery_path",
        type=Path,
        help=(
            "Path to a discovery JSON file or a directory containing "
            "discovery JSON files."
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT / "cboms",
        help="Directory for generated CBOMs (default: PROJECT_ROOT/cboms).",
    )

    return parser.parse_args()


# INPUT

def load_discovery_file(file_path):
    """Load and validate the top-level discovery structure."""

    with file_path.open("r", encoding="utf-8") as file:
        discovery = json.load(file)

    if not isinstance(discovery, dict):
        raise ValueError("Discovery JSON must contain a JSON object.")

    certificates = discovery.get("certificates")
    pqc_artifacts = discovery.get("pqc_artifacts")

    # Backward compatibility for discovery files produced before the
    # certificate/PQC collections were separated. New discovery output
    # should use the two explicit collections, but older records-only files
    # remain valid inputs to the generator. Normalize them here so every
    # downstream stage receives the same internal structure.
    if certificates is None:
        legacy_records = discovery.get("records", [])
        if not isinstance(legacy_records, list):
            raise ValueError("'records' must be a JSON array.")

        certificates = [
            record
            for record in legacy_records
            if isinstance(record, dict) and record.get("certificate")
        ]
        discovery["certificates"] = certificates

    if pqc_artifacts is None:
        legacy_records = discovery.get("records", [])
        if legacy_records is None:
            legacy_records = []
        if not isinstance(legacy_records, list):
            raise ValueError("'records' must be a JSON array.")

        pqc_artifacts = [
            record
            for record in legacy_records
            if isinstance(record, dict)
            and record.get("artifact", {}).get("type") in PQC_ARTIFACT_TYPES
        ]
        discovery["pqc_artifacts"] = pqc_artifacts

    if certificates is None:
        certificates = []
    if pqc_artifacts is None:
        pqc_artifacts = []

    if not isinstance(certificates, list):
        raise ValueError("'certificates' must be a JSON array.")

    if not isinstance(pqc_artifacts, list):
        raise ValueError("'pqc_artifacts' must be a JSON array.")

    return discovery


# IDENTIFIERS

def create_certificate_bom_ref(record):
    """Create a stable bom-ref for an X.509 certificate."""

    certificate = record.get("certificate", {})
    fingerprint = certificate.get("fingerprint", {})

    algorithm = fingerprint.get("algorithm")
    value = fingerprint.get("value")

    if str(algorithm or "").upper().replace("-", "") == "SHA256" and value:
        return f"crypto/certificate/sha256:{value.lower()}"

    asset_id = record.get("asset_id")
    if asset_id:
        return f"crypto/certificate/asset:{asset_id}"

    # A missing fingerprint is not a safe cross-host identity. Use the
    # asset identifier when available; otherwise derive a deterministic
    # local identifier from the record content.
    stable = uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(record, sort_keys=True, default=str))
    return f"crypto/certificate/generated:{stable}"


def create_signature_algorithm_bom_ref(signature):
    """Create a stable bom-ref for a certificate signature algorithm."""

    algorithm = signature.get("algorithm")
    hash_algorithm = signature.get("hash")

    if not algorithm:
        return None

    identifier = algorithm.lower()

    if hash_algorithm:
        identifier = f"{identifier}:{hash_algorithm.lower()}"

    return f"crypto/algorithm/signature:{identifier}"


def create_public_key_algorithm_bom_ref(public_key):
    """Create a stable bom-ref for a public-key algorithm."""

    algorithm = public_key.get("algorithm")
    key_size = public_key.get("key_size")
    curve = public_key.get("curve")

    if not algorithm:
        return None

    identifier = algorithm.lower()

    if curve:
        identifier = f"{identifier}:{curve.lower()}"
    elif key_size:
        identifier = f"{identifier}:{key_size}"

    return f"crypto/algorithm/public-key:{identifier}"


def create_public_key_bom_ref(record):
    """Create a stable bom-ref for certificate public-key material."""

    certificate = record.get("certificate", {})
    fingerprint = certificate.get("fingerprint", {})
    value = fingerprint.get("value")

    if value:
        return f"crypto/key/public-key:{value.lower()}"

    asset_id = record.get("asset_id")
    if asset_id:
        return f"crypto/key/public-key:{asset_id}"

    return f"crypto/key/public-key:{uuid.uuid4()}"


def create_pqc_algorithm_bom_ref(record):
    """Create a stable bom-ref for a PQC algorithm."""

    artifact = record.get("artifact", {})
    algorithm = artifact.get("algorithm")
    asset_type = artifact.get("type")

    if not algorithm or asset_type not in PQC_ARTIFACT_TYPES:
        return None

    kind = "signature" if asset_type == "pqc-signature" else "kem"
    return f"crypto/algorithm/{kind}:{algorithm.lower()}"


def create_pqc_public_key_bom_ref(record):
    """Create a stable bom-ref for a PQC public key."""

    asset_id = record.get("asset_id")
    if not asset_id:
        return None

    return f"crypto/key/public-key:{asset_id}"


def create_pqc_material_bom_ref(record, material_type):
    """Create a stable bom-ref for PQC signature/ciphertext metadata."""

    asset_id = record.get("asset_id")
    if not asset_id:
        return None

    return f"crypto/material/{material_type}:{asset_id}"


def create_pqc_artifact_bom_ref(record):
    """Create a stable bom-ref for the PQC test-artifact record."""

    asset_id = record.get("asset_id")
    if asset_id:
        return f"crypto/artifact:{asset_id}"

    return f"crypto/artifact:{uuid.uuid4()}"


# CERTIFICATE FILTERING

def get_certificate_classification(record):
    """
    Classify an X.509 certificate from X.509 metadata.

    Returns:
        root_ca, intermediate_ca, end_entity, or unknown
    """

    certificate = record.get("certificate", {}) or {}
    basic_constraints = certificate.get("basic_constraints", {}) or {}

    is_ca = bool(basic_constraints.get("ca", False))
    self_signed = bool(certificate.get("self_signed", False))

    if is_ca and self_signed:
        return "root_ca"

    if is_ca:
        return "intermediate_ca"

    return "end_entity"


def filter_actionable_certificates(records):
    """
    Exclude certificates that are clearly system trust anchors.

    PQC artifacts are never passed through this X.509 filter.
    """

    actionable = []
    statistics = {
        "root_ca": 0,
        "intermediate_ca": 0,
        "end_entity": 0,
        "unknown": 0,
    }

    for record in records:
        classification = get_certificate_classification(record)
        statistics[classification] += 1

        if classification == "root_ca":
            continue

        actionable.append(record)

    return actionable, statistics


# CERTIFICATE COMPONENT

def create_certificate_component(record, signature_bom_ref, public_key_bom_ref):
    """Create a CycloneDX 1.7 certificate component."""

    asset_id = record.get("asset_id")
    certificate = record.get("certificate", {})
    validity = certificate.get("validity", {})
    fingerprint = certificate.get("fingerprint", {})
    discovery = record.get("discovery", {})
    key_usage = record.get("key_usage", [])
    certificate_paths = discovery.get("certificate_paths", [])

    if certificate_paths:
        name = Path(certificate_paths[0]).name
    elif asset_id:
        name = asset_id
    else:
        name = "X.509 Certificate"

    certificate_properties = {}

    serial_number = certificate.get("serial_number")
    subject_name = certificate.get("subject_name")
    issuer_name = certificate.get("issuer_name")

    if serial_number:
        certificate_properties["serialNumber"] = str(serial_number)

    if subject_name:
        certificate_properties["subjectName"] = subject_name

    if issuer_name:
        certificate_properties["issuerName"] = issuer_name

    not_before = validity.get("not_before")
    if not_before:
        certificate_properties["notValidBefore"] = not_before

    not_after = validity.get("not_after")
    if not_after:
        certificate_properties["notValidAfter"] = not_after

    certificate_properties["certificateFormat"] = certificate.get(
        "type", "X.509"
    )

    if certificate_paths:
        extension = Path(certificate_paths[0]).suffix.lstrip(".").lower()
        if extension:
            certificate_properties["certificateFileExtension"] = extension

    # CycloneDX 1.7: the certificate's issuer signature algorithm
    # and subject public key are separate relationships.
    related_cryptographic_assets = []

    if signature_bom_ref:
        related_cryptographic_assets.append(
            {"type": "algorithm", "ref": signature_bom_ref}
        )

    if public_key_bom_ref:
        related_cryptographic_assets.append(
            {"type": "publicKey", "ref": public_key_bom_ref}
        )

    if related_cryptographic_assets:
        certificate_properties["relatedCryptographicAssets"] = (
            related_cryptographic_assets
        )

    properties = []

    if asset_id:
        properties.append({
            "name": f"{PROPERTY_NAMESPACE}:asset-id",
            "value": asset_id,
        })

    fingerprint_algorithm = fingerprint.get("algorithm")
    fingerprint_value = fingerprint.get("value")

    if fingerprint_algorithm:
        properties.append({
            "name": f"{PROPERTY_NAMESPACE}:fingerprint-algorithm",
            "value": fingerprint_algorithm,
        })

    if fingerprint_value:
        properties.append({
            "name": f"{PROPERTY_NAMESPACE}:fingerprint",
            "value": fingerprint_value,
        })

    classification = get_certificate_classification(record)
    properties.append({
        "name": f"{PROPERTY_NAMESPACE}:classification",
        "value": classification,
    })

    # Company-wide inventory: record every machine where this certificate
    # was discovered, while keeping the certificate itself deduplicated.
    for hostname in sorted(set(record.get("company_hosts", []))):
        properties.append({
            "name": f"{PROPERTY_NAMESPACE}:host",
            "value": str(hostname),
        })

    # Preserve host-specific observation, path, and runtime evidence.
    # Legacy aggregate properties are retained for backward compatibility.
    observation = record.get("observation", {}) or {}
    host_statuses = record.get("company_host_observation_statuses", {}) or {}
    for hostname, status in sorted(host_statuses.items()):
        properties.append({
            "name": f"{PROPERTY_NAMESPACE}:host-observation:{hostname}",
            "value": str(status),
        })
    # One aggregate summary only. Per-host properties remain authoritative.
    aggregate_statuses = sorted({str(value) for value in (record.get("company_observation_statuses", []) or []) if value})
    if not aggregate_statuses and observation.get("status"):
        aggregate_statuses = [str(observation["status"])]
    if aggregate_statuses:
        summary = aggregate_statuses[0] if len(aggregate_statuses) == 1 else "MIXED"
        properties.append({
            "name": f"{PROPERTY_NAMESPACE}:observation-status",
            "value": summary,
        })

    host_paths = record.get("company_host_paths", {}) or {}
    for hostname, paths in sorted(host_paths.items()):
        for index, path in enumerate(paths):
            properties.append({
                "name": f"{PROPERTY_NAMESPACE}:host-path:{hostname}:{index}",
                "value": str(path),
            })

    runtime_evidence = observation.get("runtime_evidence", []) or []
    # Export each unique complete evidence record. Evidence is first normalized
    # and deduplicated during company aggregation; this block preserves every
    # field supplied by discovery instead of silently dropping unfamiliar keys.
    normalized_evidence = {}
    for evidence in runtime_evidence:
        if not isinstance(evidence, dict):
            continue
        item = dict(evidence)
        item.setdefault("hostname", "unknown-host")
        normalized_evidence[json.dumps(item, sort_keys=True, separators=(",", ":"), default=str)] = item

    for index, encoded in enumerate(sorted(normalized_evidence)):
        evidence = normalized_evidence[encoded]
        for field, value in sorted(evidence.items()):
            if value is not None and value != "":
                field_name = str(field).replace("_", "-")
                properties.append({
                    "name": f"{PROPERTY_NAMESPACE}:runtime-evidence:{index}:{field_name}",
                    "value": value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(",", ":"), default=str),
                })

    configuration_evidence = observation.get("configuration_evidence", []) or []
    normalized_configuration = {}
    for evidence in configuration_evidence:
        if not isinstance(evidence, dict):
            continue
        item = dict(evidence)
        item.setdefault("hostname", "unknown-host")
        normalized_configuration[json.dumps(item, sort_keys=True, separators=(",", ":"), default=str)] = item

    for index, encoded in enumerate(sorted(normalized_configuration)):
        evidence = normalized_configuration[encoded]
        for field, value in sorted(evidence.items()):
            if value is not None and value != "":
                field_name = str(field).replace("_", "-")
                properties.append({
                    "name": f"{PROPERTY_NAMESPACE}:configuration-evidence:{index}:{field_name}",
                    "value": value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(",", ":"), default=str),
                })

    for index, path in enumerate(certificate_paths):
        properties.append({
            "name": f"{PROPERTY_NAMESPACE}:certificate-path:{index}",
            "value": str(path),
        })

    # Preserve structured locations (filesystem and native certificate stores).
    # In company-wide CBOMs these are grouped by the host that reported them.
    company_host_locations = record.get("company_host_locations", {}) or {}
    if company_host_locations:
        for hostname, locations in sorted(company_host_locations.items()):
            for index, location in enumerate(locations or []):
                properties.append({
                    "name": f"{PROPERTY_NAMESPACE}:host-location:{hostname}:{index}",
                    "value": json.dumps(location, sort_keys=True, separators=(",", ":"), default=str),
                })
    else:
        for index, location in enumerate(discovery.get("observation_locations", []) or []):
            properties.append({
                "name": f"{PROPERTY_NAMESPACE}:certificate-location:{index}",
                "value": json.dumps(location, sort_keys=True, separators=(",", ":"), default=str),
            })

    company_sources = record.get("company_observation_sources", []) or []
    if company_sources:
        for index, source in enumerate(company_sources):
            hostname = str(source.get("hostname") or "unknown-host")
            properties.append({
                "name": f"{PROPERTY_NAMESPACE}:observation-source:{hostname}:{index}",
                "value": json.dumps(source, sort_keys=True, separators=(",", ":"), default=str),
            })
    else:
        for index, source in enumerate(discovery.get("observation_sources", []) or []):
            properties.append({
                "name": f"{PROPERTY_NAMESPACE}:observation-source:{index}",
                "value": json.dumps(source, sort_keys=True, separators=(",", ":"), default=str),
            })

    if key_usage:
        # Discovery normally supplies a list of individual usages.
        # If an older collector supplied comma-joined entries, preserve
        # the data without introducing another schema field.
        normalized_key_usage = []
        for usage in key_usage:
            normalized_key_usage.extend(
                part.strip()
                for part in str(usage).split(",")
                if part.strip()
            )

        properties.append({
            "name": f"{PROPERTY_NAMESPACE}:key-usage",
            "value": ",".join(normalized_key_usage),
        })

    return {
        "type": "cryptographic-asset",
        "name": name,
        "bom-ref": create_certificate_bom_ref(record),
        "properties": properties,
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": certificate_properties,
        },
    }


# CERTIFICATE ALGORITHM COMPONENTS

def create_signature_algorithm_component(signature):
    """Create a CycloneDX algorithm component for a certificate signature."""

    algorithm = signature.get("algorithm")
    if not algorithm:
        return None

    hash_algorithm = signature.get("hash")
    bom_ref = create_signature_algorithm_bom_ref(signature)

    properties = []

    if hash_algorithm:
        properties.append({
            "name": f"{PROPERTY_NAMESPACE}:hash",
            "value": hash_algorithm,
        })

    return {
        "type": "cryptographic-asset",
        "name": algorithm,
        "bom-ref": bom_ref,
        "properties": properties,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "signature",
                "cryptoFunctions": ["sign", "verify"],
                "nistQuantumSecurityLevel": 0,
            },
        },
    }


def create_public_key_algorithm_component(public_key):
    """Create a CycloneDX algorithm component for a certificate public key."""

    algorithm = public_key.get("algorithm")
    if not algorithm:
        return None

    key_size = public_key.get("key_size")
    curve = public_key.get("curve")

    name = algorithm
    parameter_set = None

    if curve:
        name = f"{algorithm}-{curve}"
        parameter_set = curve
    elif key_size:
        name = f"{algorithm}-{key_size}"
        parameter_set = str(key_size)

    # The certificate public-key algorithm describes key material, not
    # a specific operation. Avoid inventing encrypt/decrypt semantics
    # for algorithms such as EC where the certificate may be used for
    # signing or key agreement.
    algorithm_properties = {}

    if parameter_set:
        algorithm_properties["parameterSetIdentifier"] = parameter_set

    return {
        "type": "cryptographic-asset",
        "name": name,
        "bom-ref": create_public_key_algorithm_bom_ref(public_key),
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": algorithm_properties,
        },
    }


# CERTIFICATE PUBLIC KEY MATERIAL

def create_public_key_component(record, public_key_algorithm_bom_ref):
    """Create a CycloneDX public-key material component."""

    public_key = record.get("public_key", {})
    algorithm = public_key.get("algorithm")

    if not algorithm:
        return None

    asset_id = record.get("asset_id")
    key_size = public_key.get("key_size")
    curve = public_key.get("curve")

    name = algorithm
    if curve:
        name = f"{algorithm}-{curve}"
    elif key_size:
        name = f"{algorithm}-{key_size}"

    related_properties = {
        "type": "public-key",
        "state": "active",
    }

    if asset_id:
        related_properties["id"] = asset_id

    if key_size:
        related_properties["size"] = key_size

    if curve:
        # Use the non-deprecated algorithm property name where possible.
        related_properties["format"] = curve

    related = []
    if public_key_algorithm_bom_ref:
        related.append({
            "type": "algorithm",
            "ref": public_key_algorithm_bom_ref,
        })

    certificate_bom_ref = create_certificate_bom_ref(record)
    if certificate_bom_ref:
        related.append({
            "type": "certificate",
            "ref": certificate_bom_ref,
        })

    if related:
        related_properties["relatedCryptographicAssets"] = related

    return {
        "type": "cryptographic-asset",
        "name": name,
        "bom-ref": create_public_key_bom_ref(record),
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": related_properties,
        },
    }


# PQC COMPONENTS

def create_pqc_algorithm_component(record):
    """Create a deterministic algorithm component for a PQC test artifact."""

    artifact = record.get("artifact", {})
    algorithm = artifact.get("algorithm")
    asset_type = artifact.get("type")

    if not algorithm or asset_type not in PQC_ARTIFACT_TYPES:
        return None

    is_signature = asset_type == "pqc-signature"
    primitive = "signature" if is_signature else "kem"
    functions = (
        ["sign", "verify"]
        if is_signature
        else ["encapsulate", "decapsulate"]
    )

    algorithm_properties = {
        "primitive": primitive,
        "cryptoFunctions": functions,
        "nistQuantumSecurityLevel": NIST_PQC_LEVELS.get(algorithm, 0),
    }

    # Parameter-set names such as ML-DSA-65 / ML-KEM-768 are already
    # complete identifiers, so keep the algorithm name intact and also
    # expose it as the parameter set identifier.
    algorithm_properties["parameterSetIdentifier"] = algorithm

    return {
        "type": "cryptographic-asset",
        "name": algorithm,
        "bom-ref": create_pqc_algorithm_bom_ref(record),
        "properties": [
            {
                "name": f"{PROPERTY_NAMESPACE}:test-fixture",
                "value": "true",
            },
        ],
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": algorithm_properties,
        },
    }


def create_pqc_public_key_component(record):
    """Create public-key material metadata for a PQC fixture."""

    artifact = record.get("artifact", {})
    algorithm = artifact.get("algorithm")
    public_key = record.get("public_key", {})

    if not algorithm:
        return None

    key_ref = create_pqc_public_key_bom_ref(record)
    algorithm_ref = create_pqc_algorithm_bom_ref(record)

    related = []

    if algorithm_ref:
        related.append({
            "type": "algorithm",
            "ref": algorithm_ref,
        })

    related_properties = {
        "type": "public-key",
        "state": "active",
        "id": record.get("asset_id", ""),
    }

    size_bytes = public_key.get("size_bytes")
    if size_bytes is not None:
        related_properties["size"] = int(size_bytes) * 8

    if public_key.get("encoding"):
        related_properties["format"] = public_key["encoding"]

    if related:
        related_properties["relatedCryptographicAssets"] = related

    return {
        "type": "cryptographic-asset",
        "name": f"{algorithm}-PublicKey",
        "bom-ref": key_ref,
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": related_properties,
        },
    }


def create_pqc_signature_component(record):
    """Create signature metadata for a PQC signature fixture."""

    signature = record.get("signature", {})
    algorithm = record.get("artifact", {}).get("algorithm")

    if not algorithm:
        return None

    material_ref = create_pqc_material_bom_ref(record, "signature")
    algorithm_ref = create_pqc_algorithm_bom_ref(record)

    related = []
    if algorithm_ref:
        related.append({
            "type": "algorithm",
            "ref": algorithm_ref,
        })

    properties = []
    size_bytes = signature.get("size_bytes")
    if size_bytes is not None:
        properties.append({
            "name": f"{PROPERTY_NAMESPACE}:size-bytes",
            "value": str(size_bytes),
        })

    properties.append({
        "name": f"{PROPERTY_NAMESPACE}:verified",
        "value": str(bool(signature.get("verified"))).lower(),
    })

    related_properties = {
        "type": "signature",
        "state": "active",
        "id": record.get("asset_id", ""),
        "relatedCryptographicAssets": related,
    }

    return {
        "type": "cryptographic-asset",
        "name": f"{algorithm}-Signature",
        "bom-ref": material_ref,
        "properties": properties,
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": related_properties,
        },
    }


def create_pqc_ciphertext_component(record):
    """Create ciphertext metadata for a PQC KEM fixture."""

    kem = record.get("kem", {})
    algorithm = record.get("artifact", {}).get("algorithm")

    if not algorithm:
        return None

    material_ref = create_pqc_material_bom_ref(record, "ciphertext")
    algorithm_ref = create_pqc_algorithm_bom_ref(record)

    related = []
    if algorithm_ref:
        related.append({
            "type": "algorithm",
            "ref": algorithm_ref,
        })

    properties = []
    size_bytes = kem.get("ciphertext_size_bytes")
    if size_bytes is not None:
        properties.append({
            "name": f"{PROPERTY_NAMESPACE}:size-bytes",
            "value": str(size_bytes),
        })

    properties.append({
        "name": f"{PROPERTY_NAMESPACE}:decapsulation-verified",
        "value": str(
            bool(kem.get("decapsulation_verified"))
        ).lower(),
    })

    related_properties = {
        "type": "ciphertext",
        "state": "active",
        "id": record.get("asset_id", ""),
        "relatedCryptographicAssets": related,
    }

    return {
        "type": "cryptographic-asset",
        "name": f"{algorithm}-Ciphertext",
        "bom-ref": material_ref,
        "properties": properties,
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": related_properties,
        },
    }


def create_pqc_artifact_component(record):
    """
    Create a component representing the temporary liboqs JSON fixture.

    The fixture itself contains only metadata in the discovery layer.
    Private keys, signatures, ciphertexts and shared secrets are never
    copied into this CBOM.
    """

    artifact = record.get("artifact", {})
    algorithm = artifact.get("algorithm", "unknown")
    asset_type = artifact.get("type", "unknown")
    paths = record.get("discovery", {}).get("artifact_paths", [])

    name = Path(paths[0]).name if paths else f"{algorithm}-test-fixture"

    algorithm_ref = create_pqc_algorithm_bom_ref(record)
    key_ref = create_pqc_public_key_bom_ref(record)

    related = []

    if algorithm_ref:
        related.append({
            "type": "algorithm",
            "ref": algorithm_ref,
        })

    if key_ref:
        related.append({
            "type": "publicKey",
            "ref": key_ref,
        })

    if asset_type == "pqc-signature":
        signature_ref = create_pqc_material_bom_ref(record, "signature")
        if signature_ref:
            related.append({
                "type": "signature",
                "ref": signature_ref,
            })
    elif asset_type == "pqc-kem":
        ciphertext_ref = create_pqc_material_bom_ref(record, "ciphertext")
        if ciphertext_ref:
            related.append({
                "type": "ciphertext",
                "ref": ciphertext_ref,
            })

    properties = [
        {
            "name": f"{PROPERTY_NAMESPACE}:asset-id",
            "value": record.get("asset_id", ""),
        },
        {
            "name": f"{PROPERTY_NAMESPACE}:test-fixture",
            "value": "true",
        },
        {
            "name": f"{PROPERTY_NAMESPACE}:artifact-type",
            "value": asset_type,
        },
        {
            "name": f"{PROPERTY_NAMESPACE}:format",
            "value": artifact.get("format", "JSON"),
        },
    ]

    operation = artifact.get("operation")
    if operation:
        properties.append({
            "name": f"{PROPERTY_NAMESPACE}:operation",
            "value": str(operation),
        })

    generated_at = artifact.get("generated_at")
    if generated_at:
        properties.append({
            "name": f"{PROPERTY_NAMESPACE}:generated-at",
            "value": str(generated_at),
        })

    paths = record.get("discovery", {}).get("artifact_paths", [])
    for index, path in enumerate(paths):
        properties.append({
            "name": f"{PROPERTY_NAMESPACE}:artifact-path:{index}",
            "value": str(path),
        })

    return {
        "type": "cryptographic-asset",
        "name": name,
        "bom-ref": create_pqc_artifact_bom_ref(record),
        "properties": properties,
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {
                "type": "other",
                "id": record.get("asset_id"),
                "state": "active",
                "relatedCryptographicAssets": related,
            },
        },
    }


# COMPONENT GENERATION

def generate_components(certificates, pqc_artifacts):
    """
    Generate deterministic CycloneDX components.

    X.509 root CAs are filtered as system trust anchors.
    PQC test artifacts are handled separately and are never subjected
    to X.509 certificate classification.
    """

    components = []
    algorithm_components = {}

    # ------------------------------------------------------------
    # X.509 CERTIFICATES
    # ------------------------------------------------------------

    actionable_certificates, _ = filter_actionable_certificates(
        certificates
    )

    for record in actionable_certificates:
        signature = record.get("signature", {})
        public_key = record.get("public_key", {})

        signature_bom_ref = create_signature_algorithm_bom_ref(signature)

        if signature_bom_ref and signature_bom_ref not in algorithm_components:
            component = create_signature_algorithm_component(signature)
            if component:
                algorithm_components[signature_bom_ref] = component

        public_key_algorithm_bom_ref = (
            create_public_key_algorithm_bom_ref(public_key)
        )

        if (
            public_key_algorithm_bom_ref
            and public_key_algorithm_bom_ref not in algorithm_components
        ):
            component = create_public_key_algorithm_component(public_key)
            if component:
                algorithm_components[
                    public_key_algorithm_bom_ref
                ] = component

        public_key_bom_ref = create_public_key_bom_ref(record)

        components.append(
            create_certificate_component(
                record,
                signature_bom_ref,
                public_key_bom_ref,
            )
        )

        public_key_component = create_public_key_component(
            record,
            public_key_algorithm_bom_ref,
        )

        if public_key_component:
            components.append(public_key_component)

    # ------------------------------------------------------------
    # PQC TEST ARTIFACTS
    # ------------------------------------------------------------

    for record in pqc_artifacts:
        artifact_type = record.get("artifact", {}).get("type")

        if artifact_type not in PQC_ARTIFACT_TYPES:
            continue

        algorithm_ref = create_pqc_algorithm_bom_ref(record)

        if algorithm_ref and algorithm_ref not in algorithm_components:
            component = create_pqc_algorithm_component(record)
            if component:
                algorithm_components[algorithm_ref] = component

        public_key_component = create_pqc_public_key_component(record)
        if public_key_component:
            components.append(public_key_component)

        if artifact_type == "pqc-signature":
            material_component = create_pqc_signature_component(record)
        else:
            material_component = create_pqc_ciphertext_component(record)

        if material_component:
            components.append(material_component)

        components.append(create_pqc_artifact_component(record))

    # Algorithms are deduplicated across certificates/artifacts.
    components.extend(algorithm_components.values())

    return components


# CBOM GENERATION

def generate_cbom(discovery):
    """Generate a deterministic CycloneDX 1.7 CBOM."""

    hostname = discovery.get("host", {}).get("hostname") or discovery.get("hostname", "unknown-host")

    certificates = discovery.get("certificates", [])
    pqc_artifacts = discovery.get("pqc_artifacts", [])

    components = generate_components(
        certificates,
        pqc_artifacts,
    )

    timestamp = (
        datetime.now(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "component": {
                "type": "application",
                "name": GENERATOR_NAME,
                "version": GENERATOR_VERSION,
            },
            "properties": [
                {
                    "name": f"{PROPERTY_NAMESPACE}:hostname",
                    "value": hostname,
                },
            ],
        },
        "components": components,
    }


# OUTPUT

def get_output_filename(hostname):
    return f"cbom_{hostname}.json"


def write_cbom(cbom, output_file):
    with output_file.open("w", encoding="utf-8") as file:
        json.dump(cbom, file, indent=2)


# MAIN

def certificate_identity(record):
    """Return a cross-machine identity for a certificate, preferring SHA-256."""
    fingerprint = (record.get("certificate", {}) or {}).get("fingerprint", {}) or {}
    algorithm = str(fingerprint.get("algorithm", "")).upper().replace("-", "")
    value = str(fingerprint.get("value", "")).replace(":", "").strip().lower()
    if algorithm == "SHA256" and value:
        return f"sha256:{value}"
    # Without a fingerprint, do not accidentally merge unrelated certificates.
    return f"asset:{record.get('asset_id') or uuid.uuid4()}"


def merge_certificate_records(discoveries):
    """Deduplicate certificates while preserving deterministic host-specific evidence."""
    merged = {}

    def stable_unique(items):
        by_json = {}
        for item in items:
            by_json[json.dumps(item, sort_keys=True, separators=(",", ":"), default=str)] = item
        return [by_json[key] for key in sorted(by_json)]

    for discovery in discoveries:
        hostname = str(discovery.get("hostname") or "unknown-host")
        for record in discovery.get("certificates", []):
            if not isinstance(record, dict):
                continue
            identity = certificate_identity(record)
            if identity not in merged:
                merged[identity] = json.loads(json.dumps(record))
                merged[identity]["company_hosts"] = []
                merged[identity]["company_host_paths"] = {}
                merged[identity]["company_host_observation_statuses"] = {}
                merged[identity]["company_host_locations"] = {}
                merged[identity]["company_observation_sources"] = []
                merged[identity]["company_observation_statuses"] = []
                merged[identity].setdefault("discovery", {})["certificate_paths"] = []
                merged[identity].setdefault("observation", {})["runtime_evidence"] = []
                merged[identity].setdefault("observation", {})["configuration_evidence"] = []

            target = merged[identity]
            if hostname not in target["company_hosts"]:
                target["company_hosts"].append(hostname)

            source_paths = (record.get("discovery", {}) or {}).get("certificate_paths", []) or []
            host_paths = target["company_host_paths"].setdefault(hostname, [])
            host_paths.extend(str(path) for path in source_paths if str(path) not in host_paths)
            all_paths = target["discovery"]["certificate_paths"]
            all_paths.extend(str(path) for path in source_paths if str(path) not in all_paths)

            source_locations = (record.get("discovery", {}) or {}).get("observation_locations", []) or []
            host_locations = target["company_host_locations"].setdefault(hostname, [])
            for location in source_locations:
                if location not in host_locations:
                    host_locations.append(location)
            for source in (record.get("discovery", {}) or {}).get("observation_sources", []) or []:
                host_source = dict(source)
                host_source.setdefault("hostname", hostname)
                if host_source not in target["company_observation_sources"]:
                    target["company_observation_sources"].append(host_source)

            observation = record.get("observation", {}) or {}
            status = observation.get("status")
            if status:
                rank = {"IN_USE": 3, "OBSERVED": 3, "CONFIGURED": 2, "UNUSED": 1, "AVAILABLE": 1}
                previous = target["company_host_observation_statuses"].get(hostname)
                if previous is None or rank.get(str(status).upper(), 0) > rank.get(str(previous).upper(), 0):
                    target["company_host_observation_statuses"][hostname] = str(status)

            for evidence in observation.get("runtime_evidence", []) or []:
                if not isinstance(evidence, dict):
                    continue
                host_evidence = dict(evidence)
                host_evidence.setdefault("hostname", hostname)
                target["observation"]["runtime_evidence"].append(host_evidence)

            for evidence in observation.get("configuration_evidence", []) or []:
                if not isinstance(evidence, dict):
                    continue
                host_evidence = dict(evidence)
                host_evidence.setdefault("hostname", hostname)
                target["observation"]["configuration_evidence"].append(host_evidence)

    for target in merged.values():
        target["company_hosts"] = sorted(set(target["company_hosts"]))
        target["company_observation_statuses"] = sorted(set(target["company_host_observation_statuses"].values()))
        target["discovery"]["certificate_paths"] = sorted(set(target["discovery"]["certificate_paths"]))
        target["company_host_paths"] = {
            host: sorted(set(paths)) for host, paths in sorted(target["company_host_paths"].items())
        }
        target["company_host_locations"] = {
            host: sorted(locations, key=lambda item: json.dumps(item, sort_keys=True, default=str))
            for host, locations in sorted(target["company_host_locations"].items())
        }
        target["company_observation_sources"] = stable_unique(target["company_observation_sources"])
        target["observation"]["runtime_evidence"] = stable_unique(target["observation"]["runtime_evidence"])
        target["observation"]["configuration_evidence"] = stable_unique(target["observation"]["configuration_evidence"])

    return [merged[key] for key in sorted(merged)]


def load_discoveries(discovery_files):
    discoveries = []
    for file_path in discovery_files:
        try:
            discoveries.append(load_discovery_file(file_path))
        except (OSError, json.JSONDecodeError, ValueError) as error:
            raise ValueError(f"Could not load discovery file {file_path}: {error}") from error
    return discoveries


def main():
    args = parse_arguments()
    discovery_path = args.discovery_path
    if not discovery_path.is_absolute():
        discovery_path = PROJECT_ROOT / discovery_path
    discovery_path = discovery_path.resolve()
    output_directory = args.output.resolve()

    if not discovery_path.exists():
        print(f"Discovery path does not exist: {discovery_path}")
        return 1
    if discovery_path.is_file():
        discovery_files = [discovery_path]
    elif discovery_path.is_dir():
        discovery_files = sorted(
            path for path in discovery_path.rglob("discovery_*.json") if path.is_file()
        )
        if not discovery_files:
            print(f"No discovery JSON files found in directory: {discovery_path}")
            return 1
    else:
        print(f"Discovery path is neither a file nor a directory: {discovery_path}")
        return 1

    try:
        discoveries = load_discoveries(discovery_files)
    except ValueError as error:
        print(error)
        return 1

    hostnames = sorted({str(d.get("hostname") or "unknown-host") for d in discoveries})
    certificates = merge_certificate_records(discoveries)
    pqc_by_id = {}
    for discovery in discoveries:
        hostname = str(discovery.get("hostname") or "unknown-host")
        for record in discovery.get("pqc_artifacts", []):
            if not isinstance(record, dict):
                continue
            key = record.get("asset_id") or json.dumps(record, sort_keys=True)
            if key not in pqc_by_id:
                pqc_by_id[key] = json.loads(json.dumps(record))
                pqc_by_id[key]["company_hosts"] = []
            if hostname not in pqc_by_id[key]["company_hosts"]:
                pqc_by_id[key]["company_hosts"].append(hostname)

    company_discovery = {
        "hostname": "company-wide",
        "hostnames": hostnames,
        "certificates": certificates,
        "pqc_artifacts": list(pqc_by_id.values()),
    }
    cbom = generate_cbom(company_discovery)

    # Metadata lists the fleet represented in this organization-wide CBOM.
    cbom["metadata"]["properties"] = [
        {"name": f"{PROPERTY_NAMESPACE}:scope", "value": "company-wide"},
        *[{"name": f"{PROPERTY_NAMESPACE}:host", "value": host} for host in hostnames],
    ]

    try:
        output_directory.mkdir(parents=True, exist_ok=True)
        output_file = output_directory / "cbom_company.json"
        write_cbom(cbom, output_file)
    except OSError as error:
        print(f"Could not write company CBOM: {error}")
        return 1

    actionable, stats = filter_actionable_certificates(certificates)
    pqc_count = sum(
        1 for record in pqc_by_id.values()
        if record.get("artifact", {}).get("type") in PQC_ARTIFACT_TYPES
    )
    print("Company-wide CBOM generation complete.")
    print(f"Discovery files processed: {len(discovery_files)}")
    print(f"Machines represented: {len(hostnames)}")
    print(f"Unique actionable certificates: {len(actionable)}")
    print(f"Root CA certificates excluded: {stats['root_ca']}")
    print(f"Unique PQC artifacts: {pqc_count}")
    print(f"Components generated: {len(cbom.get('components', []))}")
    print(f"Output written to: {output_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
