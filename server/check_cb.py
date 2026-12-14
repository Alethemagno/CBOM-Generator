#!/usr/bin/env python3
"""Validate company CBOM certificate aggregation against discovery_*.json files."""
import json
import sys
from collections import defaultdict
from pathlib import Path

NS = "org.cbom-generator:"


def norm_fp(value):
    return str(value or "").replace(":", "").replace("-", "").strip().lower()


def props(component):
    result = defaultdict(list)
    for prop in component.get("properties", []):
        if isinstance(prop, dict) and "name" in prop:
            result[str(prop["name"])].append(str(prop.get("value", "")))
    return result


def canonical_evidence(record, hostname):
    if not isinstance(record, dict):
        return None
    value = dict(record)
    value.setdefault("hostname", hostname)
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def main():
    if len(sys.argv) != 3:
        print(f"Usage: {Path(sys.argv[0]).name} <company-cbom.json> <discovery-dir>")
        return 2
    cbom_path, discovery_dir = map(Path, sys.argv[1:])
    expected_hosts = defaultdict(set)
    expected_paths_by_host = defaultdict(lambda: defaultdict(set))
    expected_statuses = defaultdict(dict)
    expected_evidence = defaultdict(set)
    errors = 0

    for file in sorted(discovery_dir.rglob("discovery_*.json")):
        data = json.loads(file.read_text(encoding="utf-8"))
        hostname = str(data.get("hostname") or "unknown-host")
        for record in data.get("certificates", []):
            fp = (record.get("certificate", {}) or {}).get("fingerprint", {}) or {}
            if str(fp.get("algorithm", "")).upper().replace("-", "") != "SHA256":
                continue
            certificate = record.get("certificate", {}) or {}
            constraints = certificate.get("basic_constraints", {}) or {}
            if constraints.get("ca") and certificate.get("self_signed"):
                # The generator intentionally excludes self-signed root CAs.
                continue
            identity = norm_fp(fp.get("value"))
            if not identity:
                continue
            expected_hosts[identity].add(hostname)
            for path in (record.get("discovery", {}) or {}).get("certificate_paths", []) or []:
                expected_paths_by_host[identity][hostname].add(str(path))
            status = (record.get("observation", {}) or {}).get("status")
            if status:
                expected_statuses[identity][hostname] = str(status)
            for evidence in (record.get("observation", {}) or {}).get("runtime_evidence", []) or []:
                encoded = canonical_evidence(evidence, hostname)
                if encoded:
                    expected_evidence[identity].add(encoded)

    cbom = json.loads(cbom_path.read_text(encoding="utf-8"))
    certs = [c for c in cbom.get("components", [])
             if (c.get("cryptoProperties", {}) or {}).get("assetType") == "certificate"]
    actual = defaultdict(list)
    for component in certs:
        p = props(component)
        for fingerprint in p.get(NS + "fingerprint", []):
            identity = norm_fp(fingerprint)
            if identity:
                actual[identity].append((component, p))

    print("=== Duplicate certificate components ===")
    duplicates = {fp: entries for fp, entries in actual.items() if len(entries) != 1}
    for fp, entries in duplicates.items():
        print(fp, "components:", len(entries))
        errors += 1
    if not duplicates:
        print("None")

    print("\n=== Certificate presence, host and path checks ===")
    for fp, hosts in sorted(expected_hosts.items()):
        entries = actual.get(fp, [])
        if len(entries) != 1:
            print(fp, "expected one component, found", len(entries))
            errors += 1
            continue
        _, p = entries[0]
        got_hosts = set(p.get(NS + "host", []))
        if hosts != got_hosts:
            print(fp, "HOST MISMATCH expected", sorted(hosts), "actual", sorted(got_hosts))
            errors += 1

        got_paths_by_host = defaultdict(set)
        for key, values in p.items():
            prefix = NS + "host-path:"
            if key.startswith(prefix):
                suffix = key[len(prefix):]
                # Format host-path:<hostname>:<index>; split from right so hostnames may contain colons.
                host, sep, _index = suffix.rpartition(":")
                if sep:
                    got_paths_by_host[host].update(values)
        for host, paths in expected_paths_by_host[fp].items():
            missing = paths - got_paths_by_host.get(host, set())
            if missing:
                print(fp, "MISSING HOST PATHS for", host, sorted(missing))
                errors += 1

    print("\n=== Per-host observation status checks ===")
    for fp, statuses in sorted(expected_statuses.items()):
        entries = actual.get(fp, [])
        if len(entries) != 1:
            continue
        _, p = entries[0]
        for host, status in statuses.items():
            values = p.get(NS + "host-observation:" + host, [])
            if status not in values:
                print(fp, "STATUS MISMATCH", host, "expected", status, "actual", values)
                errors += 1

    print("\n=== Runtime evidence checks ===")
    for fp, expected in sorted(expected_evidence.items()):
        entries = actual.get(fp, [])
        if len(entries) != 1:
            continue
        _, p = entries[0]
        groups = defaultdict(dict)
        prefix = NS + "runtime-evidence:"
        for key, values in p.items():
            if not key.startswith(prefix):
                continue
            tail = key[len(prefix):]
            index, sep, field = tail.partition(":")
            if sep and values:
                groups[index][field.replace("-", "_")] = values[0]
        got = {json.dumps(item, sort_keys=True, separators=(",", ":")) for item in groups.values()}
        missing = expected - got
        if missing:
            print(fp, "MISSING runtime evidence records:", len(missing))
            for item in sorted(missing):
                print("  ", item)
            errors += 1

    print(f"\nCheck complete. Errors: {errors}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
