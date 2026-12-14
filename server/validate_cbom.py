#!/usr/bin/env python3
"""
Validate a generated CycloneDX 1.7 CBOM.

This validator performs two layers of validation:

1. CycloneDX schema validation
   - Downloads the official CycloneDX 1.7 JSON schema.
   - Validates the CBOM against that schema.

2. Project integrity checks
   - Ensures every bom-ref is unique.
   - Ensures references point to existing bom-refs.
   - Checks certificate signature/public-key relationships.
   - Checks related crypto material algorithmRef relationships.
   - Checks basic consistency of custom discovery properties.

Usage:
    python3 validate_cbom.py cbom_HOSTNAME.json

Dependencies:
    python3 -m pip install jsonschema
"""

import argparse
import json
import sys
import urllib.request
from collections import Counter
from pathlib import Path

from jsonschema import Draft7Validator


SCHEMA_URL = (
    "https://cyclonedx.org/schema/"
    "bom-1.7.schema.json"
)


def parse_arguments():
    """Parse command-line arguments."""

    parser = argparse.ArgumentParser(
        description=(
            "Validate a CycloneDX 1.7 CBOM and run "
            "CBOM Generator integrity checks."
        )
    )

    parser.add_argument(
        "cbom_file",
        type=Path,
        help="Path to the CycloneDX CBOM JSON file.",
    )

    parser.add_argument(
        "--schema-file",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "bom-1.7.schema.json",
        help="Use a local CycloneDX schema JSON file (offline validation).",
    )

    parser.add_argument(
        "--schema-url",
        default=SCHEMA_URL,
        help=(
            "CycloneDX JSON schema URL. "
            f"Default: {SCHEMA_URL}"
        ),
    )

    return parser.parse_args()


def load_json_file(file_path):
    """Load a JSON file."""

    with file_path.open(
        "r",
        encoding="utf-8",
    ) as file:

        return json.load(file)


def download_schema(schema_url):
    """
    Download and parse the CycloneDX JSON schema.
    """

    print(
        f"Downloading schema: {schema_url}"
    )

    request = urllib.request.Request(
        schema_url,
        headers={
            "User-Agent": (
                "CBOM-Generator/0.1 "
                "(CycloneDX validator)"
            )
        },
    )

    with urllib.request.urlopen(
        request
    ) as response:

        return json.load(response)


def validate_schema(
    cbom,
    schema,
):
    """
    Validate the CBOM against the CycloneDX schema.

    Returns a list of validation error strings.
    """

    validator = Draft7Validator(
        schema
    )

    errors = sorted(
        validator.iter_errors(cbom),
        key=lambda error: (
            list(error.absolute_path),
            error.message,
        ),
    )

    results = []

    for error in errors:

        if error.absolute_path:

            location = (
                "$."
                + ".".join(
                    str(item)
                    for item
                    in error.absolute_path
                )
            )

        else:

            location = "$"

        results.append(
            f"{location}: {error.message}"
        )

    return results


def get_component_map(cbom):
    """
    Return a mapping of bom-ref to component.
    """

    components = cbom.get(
        "components",
        [],
    )

    component_map = {}

    for component in components:

        bom_ref = component.get(
            "bom-ref"
        )

        if bom_ref:

            component_map[
                bom_ref
            ] = component

    return component_map


def check_unique_bom_refs(cbom):
    """
    Ensure all component bom-ref values are unique.
    """

    errors = []

    refs = [
        component.get("bom-ref")
        for component
        in cbom.get(
            "components",
            [],
        )
        if component.get("bom-ref")
    ]

    counts = Counter(refs)

    duplicates = [
        bom_ref
        for bom_ref, count
        in counts.items()
        if count > 1
    ]

    for bom_ref in duplicates:

        errors.append(
            "Duplicate bom-ref: "
            f"{bom_ref}"
        )

    return errors


def check_certificate_references(
    cbom,
    component_map,
):
    """
    Verify certificate references.

    This supports the reference fields used in the
    supplied CycloneDX certificate example.
    """

    errors = []

    for component in cbom.get(
        "components",
        [],
    ):

        crypto = component.get(
            "cryptoProperties",
            {}
        )

        if crypto.get(
            "assetType"
        ) != "certificate":

            continue

        properties = crypto.get(
            "certificateProperties",
            {}
        )

        for field_name in (
            "signatureAlgorithmRef",
            "subjectPublicKeyRef",
        ):

            reference = properties.get(
                field_name
            )

            if (
                reference
                and reference
                not in component_map
            ):

                errors.append(
                    f"Certificate "
                    f"{component.get('bom-ref')} "
                    f"contains broken "
                    f"{field_name}: "
                    f"{reference}"
                )

    return errors


def check_related_crypto_references(
    cbom,
    component_map,
):
    """
    Verify algorithmRef relationships from related
    cryptographic material.
    """

    errors = []

    for component in cbom.get(
        "components",
        [],
    ):

        crypto = component.get(
            "cryptoProperties",
            {}
        )

        if crypto.get(
            "assetType"
        ) != "related-crypto-material":

            continue

        properties = crypto.get(
            "relatedCryptoMaterialProperties",
            {}
        )

        reference = properties.get(
            "algorithmRef"
        )

        if (
            reference
            and reference
            not in component_map
        ):

            errors.append(
                f"Related crypto material "
                f"{component.get('bom-ref')} "
                f"contains broken "
                f"algorithmRef: "
                f"{reference}"
            )

    return errors


def check_reference_targets(
    cbom,
    component_map,
):
    """
    Check that reference fields point to the expected
    cryptographic asset categories where possible.
    """

    errors = []

    for component in cbom.get(
        "components",
        [],
    ):

        crypto = component.get(
            "cryptoProperties",
            {}
        )

        asset_type = crypto.get(
            "assetType"
        )

        if asset_type == "certificate":

            certificate_properties = (
                crypto.get(
                    "certificateProperties",
                    {}
                )
            )

            signature_ref = (
                certificate_properties.get(
                    "signatureAlgorithmRef"
                )
            )

            if signature_ref in component_map:

                target_type = (
                    component_map[
                        signature_ref
                    ]
                    .get(
                        "cryptoProperties",
                        {}
                    )
                    .get(
                        "assetType"
                    )
                )

                if target_type != "algorithm":

                    errors.append(
                        f"Certificate "
                        f"{component.get('bom-ref')} "
                        f"signatureAlgorithmRef "
                        f"does not target an "
                        f"algorithm asset: "
                        f"{signature_ref}"
                    )

            public_key_ref = (
                certificate_properties.get(
                    "subjectPublicKeyRef"
                )
            )

            if public_key_ref in component_map:

                target_type = (
                    component_map[
                        public_key_ref
                    ]
                    .get(
                        "cryptoProperties",
                        {}
                    )
                    .get(
                        "assetType"
                    )
                )

                if (
                    target_type
                    != "related-crypto-material"
                ):

                    errors.append(
                        f"Certificate "
                        f"{component.get('bom-ref')} "
                        f"subjectPublicKeyRef "
                        f"does not target "
                        f"related crypto material: "
                        f"{public_key_ref}"
                    )

    return errors


def check_certificate_properties(cbom):
    """
    Run lightweight consistency checks specific to this
    project's generated CBOMs.
    """

    warnings = []

    for component in cbom.get(
        "components",
        [],
    ):

        crypto = component.get(
            "cryptoProperties",
            {}
        )

        if crypto.get(
            "assetType"
        ) != "certificate":

            continue

        bom_ref = component.get(
            "bom-ref",
            "<unknown>",
        )

        properties = component.get(
            "properties",
            [],
        )

        property_names = {
            item.get("name")
            for item in properties
        }

        if (
            "org.cbom-generator:asset-id"
            not in property_names
        ):

            warnings.append(
                f"Certificate {bom_ref} "
                f"is missing the project "
                f"asset ID property."
            )

        if (
            "org.cbom-generator:fingerprint"
            not in property_names
        ):

            warnings.append(
                f"Certificate {bom_ref} "
                f"is missing the project "
                f"fingerprint property."
            )

    return warnings


def run_integrity_checks(cbom):
    """
    Run all project-level integrity checks.

    Returns:
        errors, warnings
    """

    component_map = get_component_map(
        cbom
    )

    errors = []

    errors.extend(
        check_unique_bom_refs(
            cbom
        )
    )

    errors.extend(
        check_certificate_references(
            cbom,
            component_map,
        )
    )

    errors.extend(
        check_related_crypto_references(
            cbom,
            component_map,
        )
    )

    errors.extend(
        check_reference_targets(
            cbom,
            component_map,
        )
    )

    warnings = (
        check_certificate_properties(
            cbom
        )
    )

    return errors, warnings


def print_results(
    schema_errors,
    integrity_errors,
    warnings,
):
    """Print a structured validation report."""

    print()
    print("=" * 60)
    print("CBOM VALIDATION REPORT")
    print("=" * 60)

    print()
    print(
        "Schema validation:"
    )

    if not schema_errors:

        print(
            "  PASS"
        )

    else:

        print(
            f"  FAIL "
            f"({len(schema_errors)} error(s))"
        )

        for error in schema_errors:

            print(
                f"  - {error}"
            )

    print()
    print(
        "Integrity checks:"
    )

    if not integrity_errors:

        print(
            "  PASS"
        )

    else:

        print(
            f"  FAIL "
            f"({len(integrity_errors)} error(s))"
        )

        for error in integrity_errors:

            print(
                f"  - {error}"
            )

    print()
    print(
        "Project warnings:"
    )

    if not warnings:

        print(
            "  None"
        )

    else:

        print(
            f"  {len(warnings)} warning(s)"
        )

        for warning in warnings:

            print(
                f"  - {warning}"
            )

    print()
    print("=" * 60)


def main():

    args = parse_arguments()

    if not args.cbom_file.exists():

        print(
            "CBOM file does not exist: "
            f"{args.cbom_file}"
        )

        return 1

    try:

        cbom = load_json_file(
            args.cbom_file
        )

    except (
        OSError,
        json.JSONDecodeError,
    ) as error:

        print(
            "Could not load CBOM: "
            f"{error}"
        )

        return 1

    try:
        if args.schema_file and args.schema_file.is_file():
            schema = load_json_file(args.schema_file)
        elif args.schema_file:
            raise FileNotFoundError(f"CycloneDX schema file not found: {args.schema_file}")
        else:
            schema = download_schema(args.schema_url)

    except Exception as error:

        print(
            "Could not download schema: "
            f"{error}"
        )

        return 1

    print(
        "Validating CycloneDX schema..."
    )

    schema_errors = validate_schema(
        cbom,
        schema
    )

    print(
        "Running integrity checks..."
    )

    integrity_errors, warnings = (
        run_integrity_checks(
            cbom
        )
    )

    print_results(
        schema_errors,
        integrity_errors,
        warnings,
    )

    if (
        schema_errors
        or integrity_errors
    ):

        return 1

    return 0


if __name__ == "__main__":

    sys.exit(
        main()
    )
