#!/usr/bin/env python3
"""
CBOM Quantum Risk Assessor

Assesses cryptographic assets in CycloneDX 1.7 CBOM files.

Current deterministic model:
  0 = no quantum vulnerability
  1 = limited/reduced quantum security
  2 = quantum vulnerable

The assessor resolves the relationships used by the current CBOM generator:
  certificate -> relatedCryptographicAssets[algorithm]
  public-key material -> relatedCryptoMaterialProperties.algorithmRef
  PQC test artifact -> relatedCryptoMaterialProperties.relatedCryptographicAssets[algorithm]

Impact and migration effort remain explicit placeholders until the project's
final assessment tables are supplied. No NULL values are emitted.

Operational usage (available / configured / observed) and runtime observation
evidence are reported separately from cryptographic quantum risk. They do not
change the vulnerability or risk score. Assets without usage evidence retain
the value "unknown".
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# 1. PROJECT VULNERABILITY TABLE
# ---------------------------------------------------------------------------

ALGORITHM_VULNERABILITY: dict[str, int | None] = {
    "rsa": 2,
    "elgamal": 2,
    "paillier": 2,
    "ecdh": 2,
    "ecdsa": 2,
    "eddsa": 2,
    "ecies": 2,

    "ml-kem": 0,
    "mlkem": 0,
    "ml-dsa": 0,
    "mldsa": 0,
    "slh-dsa": 0,
    "slhdsa": 0,
    "xmss": 0,
    "lms": 0,
    "hss": 0,
    "frodokem": 0,
    "falcon": 0,
    "fn-dsa": 0,
    "classic mceliece": 0,
    "classic-mceliece": 0,
    "bike": 0,
    "hqc": 0,

    "sike": 2,
    "rainbow": 2,
    "sidh": 2,

    "aes": None,
    "des": 2,
    "3des": 2,
    "triple-des": 2,
    "camellia": None,
    "blowfish": None,
    "twofish": None,
    "idea": 1,
    "rc5": 1,
    "chacha20": 0,
    "rc4": 2,
    "trivium": 2,
    "salsa20": None,
    "a5/1": 2,
    "a5/2": 2,

    "md5": 2,
    "sha-1": 2,
    "sha1": 2,
    "sha-2": None,
    "sha2": None,
    "sha-3": None,
    "sha3": None,
    "whirlpool": 0,
    "blake2": None,
    "blake3": None,

    "pbkdf2": 0,
    "hkdf": 0,
    "argon2id": 0,
    "scrypt": 0,
    "bcrypt": 0,
}


PARAMETER_RULES = [
    ("aes", 128, 1),
    ("aes", 192, 0),
    ("aes", 256, 0),
    ("camellia", 128, 1),
    ("camellia", 192, 0),
    ("camellia", 256, 0),
    ("blowfish", 0, 1),
    ("twofish", 0, 1),
    ("twofish", 192, 0),
    ("twofish", 256, 0),
    ("salsa20", 128, 1),
    ("salsa20", 256, 0),
    ("sha-2", 224, 1),
    ("sha-2", 256, 0),
    ("sha-2", 384, 0),
    ("sha-2", 512, 0),
    ("sha-3", 224, 1),
    ("sha-3", 256, 0),
    ("sha-3", 384, 0),
    ("sha-3", 512, 0),
    ("blake2", 224, 1),
    ("blake2", 256, 0),
    ("blake2", 384, 0),
    ("blake2", 512, 0),
    ("blake3", 224, 1),
    ("blake3", 256, 0),
    ("blake3", 384, 0),
    ("blake3", 512, 0),
]


# ---------------------------------------------------------------------------
# 2. RISK MATRIX
# ---------------------------------------------------------------------------

RISK_MATRIX: dict[tuple[int, int, int | None], int] = {
    (1, 1, None): 1,
    (1, 2, None): 1,
    (1, 3, 1): 1,
    (1, 3, 2): 2,
    (1, 3, 3): 2,

    (2, 1, 1): 1,
    (2, 1, 2): 1,
    (2, 1, 3): 2,
    (2, 2, 1): 2,
    (2, 2, 2): 2,
    (2, 2, 3): 3,
    (2, 3, 1): 3,
    (2, 3, 2): 4,
    (2, 3, 3): 4,
}


# Explicit placeholders until the final project tables are available.
IMPACT = 1
MIGRATION_EFFORT = 1


# ---------------------------------------------------------------------------
# 3. NORMALIZATION / EXTRACTION
# ---------------------------------------------------------------------------

def normalize(text: str) -> str:
    text = str(text).strip().lower()
    text = re.sub(r"[_\s]+", "-", text)
    return text


def component_properties(component: dict[str, Any]) -> dict[str, Any]:
    return {
        str(p.get("name", "")): p.get("value")
        for p in component.get("properties", [])
        if p.get("name")
    }


def related_assets(component: dict[str, Any]) -> list[dict[str, Any]]:
    cp = component.get("cryptoProperties", {})
    result: list[dict[str, Any]] = []

    for container in (
        cp.get("certificateProperties", {}),
        cp.get("relatedCryptoMaterialProperties", {}),
        cp.get("protocolProperties", {}),
        cp.get("algorithmProperties", {}),
    ):
        assets = container.get("relatedCryptographicAssets", [])
        if isinstance(assets, list):
            result.extend(a for a in assets if isinstance(a, dict))

    return result


def extract_related_ref(
    component: dict[str, Any],
    asset_type: str,
) -> str | None:
    for relation in related_assets(component):
        if str(relation.get("type", "")).lower() == asset_type.lower():
            ref = relation.get("ref")
            if ref:
                return str(ref)
    return None


def extract_algorithm_ref(component: dict[str, Any]) -> str | None:
    cp = component.get("cryptoProperties", {})
    material = cp.get("relatedCryptoMaterialProperties", {})
    ref = material.get("algorithmRef")
    if ref:
        return str(ref)
    return None


def algorithm_from_name(text: str) -> str | None:
    """
    Identify the cryptographic primitive, not the certificate fingerprint hash.

    Important:
      sha256WithRSAEncryption -> rsa
      sha1WithRSAEncryption   -> rsa
      ecdsa-with-SHA256       -> ecdsa
    """
    t = normalize(text)
    compact = t.replace("-", "")

    # Composite signature schemes must be handled before generic SHA matching.
    if "sha1withrsaencryption" in compact:
        return "rsa"
    if "sha224withrsaencryption" in compact:
        return "rsa"
    if "sha256withrsaencryption" in compact:
        return "rsa"
    if "sha384withrsaencryption" in compact:
        return "rsa"
    if "sha512withrsaencryption" in compact:
        return "rsa"

    if "ecdsa-with-sha" in t or "ecdsawithsha" in compact:
        return "ecdsa"

    # Most specific algorithm names first.
    candidates = sorted(ALGORITHM_VULNERABILITY, key=len, reverse=True)
    for algorithm in candidates:
        if normalize(algorithm) in t or normalize(algorithm).replace("-", "") in compact:
            return algorithm

    # X.509 public-key names.
    if "rsapublickey" in compact:
        return "rsa"
    if "ecpublickey" in compact:
        # The current generator models these as EC public-key encryption/decryption
        # assets and the project's vulnerability table represents them as ECDH.
        return "ecdh"

    return None


def algorithm_for_component(
    component: dict[str, Any],
    components_by_ref: dict[str, dict[str, Any]],
) -> tuple[str | None, str]:
    """
    Return (algorithm, basis).

    basis identifies where the algorithm was resolved from, which makes the
    assessment auditable and prevents fingerprint/algorithm confusion.
    """
    cp = component.get("cryptoProperties", {})
    asset_type = cp.get("assetType", "")

    # Certificate: use its related signature algorithm.
    if asset_type == "certificate":
        ref = extract_related_ref(component, "algorithm")
        if ref and ref in components_by_ref:
            algorithm = algorithm_from_name(components_by_ref[ref].get("name", ""))
            if algorithm:
                return algorithm, f"certificate.relatedCryptographicAssets -> {ref}"

    # Related cryptographic material: use algorithmRef.
    if asset_type == "related-crypto-material":
        ref = extract_algorithm_ref(component)
        if ref and ref in components_by_ref:
            algorithm = algorithm_from_name(components_by_ref[ref].get("name", ""))
            if algorithm:
                return algorithm, f"relatedCryptoMaterialProperties.algorithmRef -> {ref}"

        # Fallback for an algorithm relationship on a synthetic artifact.
        ref = extract_related_ref(component, "algorithm")
        if ref and ref in components_by_ref:
            algorithm = algorithm_from_name(components_by_ref[ref].get("name", ""))
            if algorithm:
                return algorithm, f"relatedCryptographicAssets -> {ref}"

    # Algorithm component: identify directly from its own name.
    if asset_type == "algorithm":
        algorithm = algorithm_from_name(component.get("name", ""))
        if algorithm:
            return algorithm, "algorithm component name"

    # Generic fallback.
    algorithm = algorithm_from_name(component.get("name", ""))
    if algorithm:
        return algorithm, "component name"

    return None, "unresolved"


def extract_key_size(component: dict[str, Any]) -> int | None:
    cp = component.get("cryptoProperties", {})
    material = cp.get("relatedCryptoMaterialProperties", {})

    # Current CBOM generator stores public-key material size directly here.
    if isinstance(material.get("size"), int):
        return material["size"]

    props = component_properties(component)

    for name, value in props.items():
        lname = name.lower()
        if "key-size" in lname or "keysize" in lname:
            match = re.search(r"\b(\d{2,6})\b", str(value))
            if match:
                return int(match.group(1))

    return None


def extract_parameter_set(component: dict[str, Any]) -> str | None:
    cp = component.get("cryptoProperties", {})
    alg = cp.get("algorithmProperties", {})
    value = alg.get("parameterSetIdentifier")
    if value:
        return str(value)
    return None


def extract_hash_size(component: dict[str, Any]) -> int | None:
    props = component_properties(component)
    for name, value in props.items():
        if name.lower() == "org.cbom-generator:hash":
            match = re.search(r"(224|256|384|512)", str(value))
            if match:
                return int(match.group(1))
    return None


def parameterized_vulnerability(
    algorithm: str,
    component: dict[str, Any],
) -> int | None:
    key_size = extract_key_size(component)
    hash_size = extract_hash_size(component)

    if algorithm in {"aes", "camellia", "twofish", "salsa20"}:
        size = key_size
        if size is not None:
            for alg, expected, score in PARAMETER_RULES:
                if alg == algorithm and expected == size:
                    return score

        # Preserve the project table's unknown/variable classification.
        for alg, expected, score in PARAMETER_RULES:
            if alg == algorithm and expected == 0:
                return score

    if algorithm in {"sha-2", "sha2", "sha-3", "sha3", "blake2", "blake3"}:
        effective = {
            "sha2": "sha-2",
            "sha3": "sha-3",
        }.get(algorithm, algorithm)

        size = hash_size
        if size is not None:
            for alg, expected, score in PARAMETER_RULES:
                if alg == effective and expected == size:
                    return score

    return None


def vulnerability_for_component(
    component: dict[str, Any],
    algorithm: str,
) -> int | None:
    base = ALGORITHM_VULNERABILITY.get(algorithm)

    if base is not None:
        return base

    return parameterized_vulnerability(algorithm, component)


# ---------------------------------------------------------------------------
# 4. RISK CALCULATION
# ---------------------------------------------------------------------------

def calculate_risk(
    vulnerability: int,
    impact: int = IMPACT,
    migration_effort: int = MIGRATION_EFFORT,
) -> int:
    if vulnerability == 0:
        return 0

    if vulnerability == 1 and impact in (1, 2):
        return RISK_MATRIX[(1, impact, None)]

    return RISK_MATRIX[(vulnerability, impact, migration_effort)]


# ---------------------------------------------------------------------------
# 5. ASSESSMENT RECORDS
# ---------------------------------------------------------------------------

def extract_runtime_evidence(component: dict[str, Any]) -> dict[str, Any]:
    """Collect observation/runtime evidence without treating it as crypto risk."""
    props = component_properties(component)
    evidence: dict[str, Any] = {}

    # Preserve explicit generator properties using stable, human-readable keys.
    for name, value in props.items():
        lname = name.lower()
        if any(token in lname for token in (
            "observation-status", "runtime-evidence", "observed-at",
            "observation-file", "endpoint", "tls-version", "tls-cipher",
            "cipher-suite", "sni", "process", "config-file",
        )):
            key = name.split(":", 1)[-1] if ":" in name else name
            evidence[key] = value

    cp = component.get("cryptoProperties", {})
    cert_props = cp.get("certificateProperties", {})
    if isinstance(cert_props, dict):
        for key in ("observationStatus", "runtimeEvidence", "observedAt"):
            if cert_props.get(key) not in (None, "", [], {}):
                evidence[key] = cert_props[key]

    # Some generator versions place evidence on the component itself.
    for key in ("observation-status", "runtime-evidence", "observed-at"):
        if component.get(key) not in (None, "", [], {}):
            evidence[key] = component[key]

    return evidence


def extract_usage_status(component: dict[str, Any]) -> str:
    """Return the standardized available/configured/observed usage vocabulary.

    "unknown" is retained only when the CBOM has no usable usage evidence.
    Operational usage is independent of quantum-vulnerability scoring.
    """
    props = component_properties(component)
    cp = component.get("cryptoProperties", {})
    cert_props = cp.get("certificateProperties", {}) if isinstance(cp, dict) else {}

    remote_traffic_confirmed = any(
        name.lower().endswith((":traffic-from-remote-machine", ":remote-traffic-confirmed"))
        and str(value).strip().lower() in {"true", "1", "yes"}
        for name, value in props.items()
    )
    if remote_traffic_confirmed:
        return "observed"

    candidates = [
        props.get("org.cbom-generator:observation-status"),
        props.get("org.cbom-generator:usage-status"),
        props.get("org.cbom-generator:certificate-status"),
        cert_props.get("observationStatus") if isinstance(cert_props, dict) else None,
        component.get("observation-status"),
        component.get("usage-status"),
    ]
    for candidate in candidates:
        if candidate:
            value = str(candidate).strip().lower().replace("_", "-").replace(" ", "-")
            if value in {"observed", "in-use", "in-use-at-runtime", "listening", "mounted"}:
                return "configured"
            if value == "configured":
                return "configured"
            if value in {"available", "unused"}:
                # "unused" is a legacy input synonym; output the agreed vocabulary.
                return "available"

    # Configuration, mounting, and listening indicate configured, not observed traffic.
    for name, value in props.items():
        lname = name.lower()
        if any(token in lname for token in ("config-file", "configured", "runtime-evidence", "certificate-path", "certificate-location", "host-location")) and value:
            return "configured"

    return "unknown"


def build_assessment(
    component: dict[str, Any],
    components_by_ref: dict[str, dict[str, Any]],
    machine_settings: dict[str, dict[str, int]] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    bom_ref = component.get("bom-ref")
    if not bom_ref:
        return None, {
            "asset_name": component.get("name", ""),
            "reason": "component has no bom-ref",
        }

    algorithm, basis = algorithm_for_component(component, components_by_ref)

    if algorithm is None:
        return None, {
            "asset_id": bom_ref,
            "asset_name": component.get("name", ""),
            "reason": basis,
        }

    vulnerability = vulnerability_for_component(component, algorithm)

    if vulnerability is None:
        return None, {
            "asset_id": bom_ref,
            "asset_name": component.get("name", ""),
            "algorithm": algorithm,
            "reason": "algorithm is parameter-dependent and no applicable table row was found",
        }

    props = component_properties(component)

    component_hosts = [
        str(value).strip()
        for name, value in component_properties(component).items()
        if name == "org.cbom-generator:host" and str(value).strip()
    ]
    settings = machine_settings or {}
    host_parameters = [
        (host, settings[host]["criticality"], settings[host]["migration_difficulty"])
        for host in component_hosts
        if host in settings
        and settings[host].get("criticality") in (1, 2, 3)
        and settings[host].get("migration_difficulty") in (1, 2, 3)
    ]
    if host_parameters:
        # If an asset is associated with multiple machines, use the highest resulting risk.
        host, impact, migration_effort = max(
            host_parameters,
            key=lambda item: calculate_risk(vulnerability, item[1], item[2]),
        )
    else:
        host, impact, migration_effort = "", IMPACT, MIGRATION_EFFORT

    assessment: dict[str, Any] = {
        "asset_id": bom_ref,
        "asset_name": component.get("name", ""),
        "component_type": component.get("type", ""),
        "asset_type": component.get("cryptoProperties", {}).get("assetType", ""),
        "algorithm": algorithm,
        "algorithm_resolution": basis,
        "vulnerability": vulnerability,
        "impact": impact,
        "migration_effort": migration_effort,
        "quantum_risk": calculate_risk(vulnerability, impact, migration_effort),
    }
    if host:
        assessment["machine_hostname"] = host

    # Operational usage is deliberately separate from cryptographic vulnerability
    # and quantum-risk calculations.
    assessment["usage_status"] = extract_usage_status(component)
    runtime_evidence = extract_runtime_evidence(component)
    if runtime_evidence:
        assessment["runtime_evidence"] = runtime_evidence

    key_size = extract_key_size(component)
    if key_size is not None:
        assessment["key_size"] = key_size

    parameter_set = extract_parameter_set(component)
    if parameter_set is not None:
        assessment["parameter_set"] = parameter_set

    hash_size = extract_hash_size(component)
    if hash_size is not None:
        assessment["hash_size"] = hash_size

    usages = []
    for name, value in props.items():
        if "key-usage" in name.lower():
            usages.extend(
                part.strip()
                for part in str(value).split(",")
                if part.strip()
            )
    if usages:
        assessment["key_usage"] = sorted(set(usages))

    curves = []
    for name, value in props.items():
        if "curve" in name.lower():
            curves.append(str(value))
    if curves:
        assessment["curves"] = sorted(set(curves))

    # Useful audit information for the synthetic PQC fixtures.
    artifact_type = props.get("org.cbom-generator:artifact-type")
    if artifact_type:
        assessment["artifact_type"] = artifact_type

    operation = props.get("org.cbom-generator:operation")
    if operation:
        assessment["operation"] = operation

    return assessment, None


def assess_cbom(cbom_path: Path, machine_settings: dict[str, dict[str, int]] | None = None) -> dict[str, Any]:
    with cbom_path.open("r", encoding="utf-8") as f:
        cbom = json.load(f)

    components = cbom.get("components", [])
    components_by_ref = {
        str(c.get("bom-ref")): c
        for c in components
        if c.get("bom-ref")
    }

    assessments = []
    unassessed = []

    for component in components:
        component_hosts = list(dict.fromkeys(
            str(prop.get("value", "")).strip()
            for prop in component.get("properties", []) or []
            if prop.get("name") == "org.cbom-generator:host" and str(prop.get("value", "")).strip()
        ))
        assessment_targets = []
        if component_hosts and machine_settings:
            for host in component_hosts:
                host_component = dict(component)
                host_component["properties"] = [
                    prop for prop in (component.get("properties", []) or [])
                    if prop.get("name") != "org.cbom-generator:host" or str(prop.get("value", "")).strip() == host
                ]
                assessment_targets.append(host_component)
        else:
            assessment_targets.append(component)

        for target in assessment_targets:
            assessment, issue = build_assessment(target, components_by_ref, machine_settings)
            if assessment is not None:
                assessments.append(assessment)
            elif issue is not None:
                unassessed.append(issue)

    vulnerability_counts: dict[str, int] = {}
    risk_counts: dict[str, int] = {}

    for item in assessments:
        v = str(item["vulnerability"])
        r = str(item["quantum_risk"])
        vulnerability_counts[v] = vulnerability_counts.get(v, 0) + 1
        risk_counts[r] = risk_counts.get(r, 0) + 1

    result: dict[str, Any] = {
        "source_cbom": cbom_path.name,
        "status": "completed",
        "assessment_count": len(assessments),
        "unassessed_count": len(unassessed),
        "methodology": {
            "vulnerability_scale": {
                "0": "no quantum vulnerability",
                "1": "limited/reduced quantum security",
                "2": "quantum vulnerable",
            },
            "impact": "per-machine",
            "migration_effort": "per-machine",
            "impact_and_migration_status": "configured_by_machine",
        },
        "summary": {
            "vulnerability_counts": vulnerability_counts,
            "quantum_risk_counts": risk_counts,
        },
        "assessments": assessments,
    }

    if unassessed:
        result["unassessed_assets"] = unassessed

    return result


# ---------------------------------------------------------------------------
# 6. CLI
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Assess quantum risk for a CycloneDX 1.7 environment-wide CBOM JSON file."
    )
    parser.add_argument(
        "cbom_json",
        type=Path,
        help="Path to the single environment-wide CBOM JSON file.",
    )
    parser.add_argument(
        "--machine-settings",
        type=Path,
        default=None,
        help="JSON file containing per-host criticality and migration_difficulty values.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("quantum-assessments"),
        help="Output directory (default: quantum-assessments).",
    )

    args = parser.parse_args()

    if not args.cbom_json.is_file() or args.cbom_json.suffix.lower() != ".json":
        print(f"Error: expected an existing .json CBOM file: {args.cbom_json}", file=sys.stderr)
        return 1

    args.output.mkdir(parents=True, exist_ok=True)

    print(f"[+] Assessing {args.cbom_json.name} ...")
    try:
        machine_settings = {}
        if args.machine_settings and args.machine_settings.is_file():
            machine_settings = json.loads(args.machine_settings.read_text(encoding="utf-8"))
            if not isinstance(machine_settings, dict):
                raise ValueError("Machine settings file must contain a JSON object.")
        result = assess_cbom(args.cbom_json, machine_settings)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"[!] Failed to assess {args.cbom_json}: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[!] Unexpected assessment failure for {args.cbom_json}: {exc}", file=sys.stderr)
        return 1

    output_path = args.output / f"{args.cbom_json.stem}_quantum_risk.json"

    try:
        with output_path.open("w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
            f.write("\n")
    except OSError as exc:
        print(f"[!] Failed to write assessment output {output_path}: {exc}", file=sys.stderr)
        return 1

    print(
        f"    -> {output_path} "
        f"({result['assessment_count']} assessed, "
        f"{result['unassessed_count']} unassessed)"
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
