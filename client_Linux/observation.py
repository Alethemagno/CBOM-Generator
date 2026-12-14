#!/usr/bin/env python3
"""
CBOM Generator - Observation

Enumerates local listening sockets, identifies their owning processes where
possible, probes TCP listeners for TLS, and reports presented certificates.
Observation does not generate CBOMs or classify cryptographic risk.

Run with sudo for the most complete listener/process information:
    sudo python3 observation.py
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import os
import re
import shutil
import shlex
import socket
import ssl
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import json

DEFAULT_REPORT = Path("observation_report.txt")
CERTIFICATE_SUFFIXES = {".crt", ".cer", ".pem", ".cert", ".der"}


CONFIGURATION_ROOTS = [
    "/etc/nginx", "/etc/apache2", "/etc/haproxy",
    "/etc/postfix", "/etc/dovecot", "/etc/ssl",
]
CONFIG_SKIP_DIRS = {".git", "__pycache__", "cache", "cache.d", "private"}
CONFIG_MAX_FILE_BYTES = 2 * 1024 * 1024
CERTIFICATE_DIRECTIVE_RE = re.compile(
    r"(?i)\b(ssl_certificate(?:_key)?|SSLCertificate(?:Key|Chain|CA)?File|"
    r"smtpd_tls_(?:cert|key)_file|smtp_tls_(?:cert|key)_file|"
    r"ssl_cert|ssl_key|crt|ca-file|cert|certificate|keyfile)\b"
    r"\s*(?:=|:)?\s*[\"']?([^\s;\"']+)",
)

def inspect_certificate_configuration() -> list[dict[str, Any]]:
    """Best-effort scan of common TLS service configuration for certificate paths.

    This records configuration references only; it does not claim the referenced
    certificate is loaded or served at runtime. Private-key paths are not emitted.
    """
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, str]] = set()
    for root_text in CONFIGURATION_ROOTS:
        root = Path(root_text)
        if not root.exists():
            continue
        candidates = [root] if root.is_file() else root.rglob("*")
        for path in candidates:
            try:
                if not path.is_file() or path.stat().st_size > CONFIG_MAX_FILE_BYTES:
                    continue
                if any(part in CONFIG_SKIP_DIRS for part in path.parts):
                    continue
                raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except (OSError, UnicodeError):
                continue
            for line_number, raw in enumerate(raw_lines, 1):
                stripped = raw.strip()
                if not stripped or stripped.startswith(("#", "//", "*")):
                    continue
                for match in CERTIFICATE_DIRECTIVE_RE.finditer(stripped):
                    directive, value = match.group(1), match.group(2)
                    # Ignore URLs and variables; retain filesystem-like references,
                    # including certificate paths that have no conventional extension.
                    if value.startswith(("http://", "https://", "$")):
                        continue
                    if not (Path(value).suffix or "/" in value or "\\" in value):
                        continue
                    # Never export private-key paths as certificate evidence.
                    if "key" in directive.lower():
                        continue
                    key = (str(path), line_number, directive, value)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append({
                        "config_file": str(path), "line": line_number,
                        "directive": directive, "certificate_path": value,
                    })
    return findings


def run_command(command: list[str], timeout: int = 10) -> str:
    """Run a command and return stdout, or an empty string if unavailable."""
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
        return result.stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError):
        return ""


def get_listening_sockets() -> list[dict[str, Any]]:
    """Return listening TCP/UDP sockets reported by ss."""
    output = run_command(["ss", "-H", "-lntup"])
    listeners: list[dict[str, Any]] = []

    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue

        protocol = fields[0].lower()
        local_address = fields[4]
        process_info = " ".join(fields[5:]) if len(fields) > 5 else "Unknown"

        host, port = split_host_port(local_address)
        pid_match = re.search(r"\bpid=(\d+)", process_info)
        listeners.append({
            "protocol": protocol,
            "address": local_address,
            "host": host,
            "port": port,
            "process": process_info or "Unknown",
            "pid": int(pid_match.group(1)) if pid_match else None,
        })

    return listeners


def split_host_port(address: str) -> tuple[str, int | None]:
    """Parse ss local endpoint strings, including IPv6 and interface scopes."""
    address = address.strip()

    if address.startswith("[") and "]:" in address:
        host, port_text = address[1:].rsplit("]:", 1)
    elif ":" in address:
        host, port_text = address.rsplit(":", 1)
    else:
        return address, None

    # ss can append an interface scope, e.g. 127.0.0.53%lo
    host = host.split("%", 1)[0]
    try:
        return host, int(port_text)
    except ValueError:
        return host, None


def candidate_connect_hosts(host: str) -> list[str]:
    """Return practical loopback destinations for wildcard-bound listeners."""
    if host in ("0.0.0.0", "*"):
        return ["127.0.0.1"]
    if host in ("::", "[::]"):
        return ["::1", "127.0.0.1"]
    return [host]


def tls_probe(host: str, port: int, server_hostname: str | None = None,
              timeout: float = 3.0) -> dict[str, Any] | None:
    """
    Attempt a TLS handshake and return peer certificate metadata.
    Certificate verification is intentionally disabled: observation is
    recording what the service presents, not validating trust.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    for connect_host in candidate_connect_hosts(host):
        try:
            raw_sock = socket.create_connection(
                (connect_host, port), timeout=timeout
            )
            with raw_sock:
                with context.wrap_socket(
                    raw_sock,
                    server_hostname=server_hostname or None,
                ) as tls_sock:
                    der_cert = tls_sock.getpeercert(binary_form=True)
                    if not der_cert:
                        continue

                    fingerprint = hashlib.sha256(der_cert).hexdigest().upper()
                    fingerprint_colon = ":".join(
                        fingerprint[i:i + 2] for i in range(0, len(fingerprint), 2)
                    )
                    return {
                        "connect_host": connect_host,
                        "server_hostname": server_hostname or "Not specified",
                        "tls_version": tls_sock.version() or "Unknown",
                        "cipher": tls_sock.cipher()[0] if tls_sock.cipher() else "Unknown",
                        "certificate_der": der_cert,
                        "fingerprint": fingerprint,
                        "fingerprint_colon": fingerprint_colon,
                    }
        except (OSError, ssl.SSLError, ValueError):
            continue

    return None


def der_to_pem(der_cert: bytes) -> str:
    """Convert a DER certificate to PEM text using standard-library base64."""
    import base64

    encoded = base64.b64encode(der_cert).decode("ascii")
    lines = [encoded[i:i + 64] for i in range(0, len(encoded), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


def openssl_certificate_details(der_cert: bytes) -> dict[str, str]:
    """Use OpenSSL to extract readable certificate fields from DER bytes."""
    if shutil.which("openssl") is None:
        return {}

    try:
        result = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout",
             "-subject", "-issuer", "-dates", "-serial", "-text"],
            input=der_cert,
            capture_output=True,
            timeout=5,
            check=False,
        )
        text = result.stdout.decode("utf-8", errors="replace")
        if result.returncode != 0:
            return {}

        details: dict[str, str] = {}
        for line in text.splitlines():
            stripped = line.strip()
            for key, prefix in (
                ("subject", "subject="),
                ("issuer", "issuer="),
                ("not_before", "notBefore="),
                ("not_after", "notAfter="),
                ("serial", "serial="),
            ):
                if stripped.startswith(prefix):
                    details[key] = stripped[len(prefix):].strip()

        # Capture public-key and signature algorithm descriptions.
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("Public Key Algorithm:"):
                details["public_key_algorithm"] = stripped.split(":", 1)[1].strip()
            elif stripped.startswith("Public-Key:"):
                details["public_key_size"] = stripped.split(":", 1)[1].strip()
            elif stripped.startswith("Signature Algorithm:") and "signature_algorithm" not in details:
                details["signature_algorithm"] = stripped.split(":", 1)[1].strip()

        return details
    except (subprocess.TimeoutExpired, OSError):
        return {}


def nginx_config_files() -> list[Path]:
    """Return the main Nginx configuration and included *.conf files."""
    candidates = [Path("/etc/nginx/nginx.conf")]
    conf_dir = Path("/etc/nginx/conf.d")
    sites_dir = Path("/etc/nginx/sites-enabled")

    for directory in (conf_dir, sites_dir):
        if directory.exists():
            try:
                candidates.extend(x for x in directory.rglob("*") if x.is_file())
            except OSError:
                pass

    # Preserve order while removing duplicate paths.
    result = []
    seen = set()
    for path in candidates:
        try:
            resolved = str(path.resolve())
            if path.is_file() and resolved not in seen:
                seen.add(resolved)
                result.append(path)
        except OSError:
            continue
    return result


def strip_nginx_comments(line: str) -> str:
    """Remove comments while respecting quoted strings in simple directives."""
    output = []
    quote = None
    escaped = False
    for char in line:
        if escaped:
            output.append(char)
            escaped = False
            continue
        if char == "\\\\" and quote:
            output.append(char)
            escaped = True
            continue
        if quote:
            output.append(char)
            if char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
            output.append(char)
        elif char == "#":
            break
        else:
            output.append(char)
    return "".join(output)


def inspect_nginx_configuration() -> list[dict[str, str]]:
    """
    Extract ssl_certificate, ssl_certificate_key, and server_name directives
    from Nginx configuration. This is a lightweight directive scanner, not a
    full Nginx parser; it associates directives with the nearest server block.
    """
    findings: list[dict[str, str]] = []

    for config_path in nginx_config_files():
        try:
            lines = config_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        server_depths: list[int] = []
        depth = 0
        current_server_names: list[str] = []
        current_listens: list[str] = []
        current_cert = ""
        current_key = ""

        for raw_line in lines:
            line = strip_nginx_comments(raw_line).strip()
            if not line:
                continue

            # Detect entry into a server block. Nginx blocks generally use
            # "server {" on one line; this intentionally avoids pretending to
            # be a complete parser for arbitrary multiline syntax.
            if re.search(r"\bserver\s*\{", line):
                server_depths.append(depth + line.count("{"))
                current_server_names = []
                current_listens = []
                current_cert = ""
                current_key = ""

            if server_depths:
                name_match = re.search(r"\bserver_name\s+([^;]+);", line)
                if name_match:
                    current_server_names = name_match.group(1).split()

                listen_match = re.search(r"\blisten\s+([^;]+);", line)
                if listen_match:
                    current_listens.extend(listen_match.group(1).split())

                cert_match = re.search(r"\bssl_certificate\s+([^;]+);", line)
                if cert_match:
                    current_cert = cert_match.group(1).strip().strip("'\\\"")

                key_match = re.search(r"\bssl_certificate_key\s+([^;]+);", line)
                if key_match:
                    current_key = key_match.group(1).strip().strip("'\\\"")

                # Record once both directives are known; one record per server
                # block with the current directives and server names.
                if current_cert or current_key:
                    record = {
                        "config_file": str(config_path),
                        "server_names": " ".join(current_server_names) or "(default / unspecified)",
                        "listen": " ".join(current_listens),
                        "certificate_path": current_cert or "(not specified)",
                        "private_key_path": current_key or "(not specified)",
                    }
                    if record not in findings:
                        findings.append(record)

            depth += line.count("{") - line.count("}")
            if server_depths and depth < server_depths[-1]:
                server_depths.pop()
                current_server_names = []
                current_cert = ""
                current_key = ""

    # Merge incremental records from the same server block. The line scanner may
    # first see the certificate directive and only later see the private-key line.
    merged: dict[tuple[str, str, str], dict[str, str]] = {}
    for finding in findings:
        key = (
            finding.get("config_file", ""),
            finding.get("server_names", ""),
            finding.get("certificate_path", ""),
        )
        if key not in merged:
            merged[key] = dict(finding)
        elif finding.get("private_key_path", "(not specified)") != "(not specified)":
            merged[key]["private_key_path"] = finding["private_key_path"]
        if finding.get("listen"):
            merged[key]["listen"] = finding["listen"]

    return list(merged.values())


def nginx_sni_for_endpoint(config_findings: list[dict[str, str]],
                           port: int) -> list[str | None]:
    """Return server names whose Nginx listen directive matches this port."""
    names: list[str] = []
    for finding in config_findings:
        cert_path = finding.get("certificate_path", "")
        if not cert_path or cert_path.startswith("("):
            continue

        listen_values = finding.get("listen", "").split()
        listen_ports: set[int] = set()
        for value in listen_values:
            # Supports common forms: 443, 0.0.0.0:443, [::]:443, 443 ssl.
            candidate = value.rsplit(":", 1)[-1]
            candidate = candidate.strip("[]")
            if candidate.isdigit():
                listen_ports.add(int(candidate))
        # If listen wasn't captured, don't falsely associate this block to
        # every port; allow SNI fallback only when no listen metadata exists.
        if listen_ports and port not in listen_ports:
            continue

        for name in finding.get("server_names", "").split():
            if name and name != "_" and not name.startswith("(") and name not in names:
                names.append(name)
    return names or [None]


def resolve_configured_path(path_text: str) -> str:
    """Resolve a configured absolute path or report the original unresolved value."""
    if not path_text or path_text.startswith("("):
        return path_text or "(not specified)"
    path = Path(path_text)
    if path.is_absolute():
        return str(path)
    return f"{path_text} (relative path; resolution requires service prefix)"


def hostname_candidates(port: int,
                        config_findings: list[dict[str, str]]) -> list[str | None]:
    """Return SNI names applicable to a listener port, then try no SNI."""
    names = nginx_sni_for_endpoint(config_findings, port)
    if None not in names:
        names.append(None)
    return names


def observe_tls(listeners: list[dict[str, Any]],
                config_findings: list[dict[str, str]],
                timeout: float = 3.0) -> list[dict[str, Any]]:
    """Probe TCP listeners and associate observations with config by port/SNI.

    Observation records certificates presented over TLS only. It does not
    search for, open, parse, or fingerprint local certificate files.
    """
    results: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()

    for listener in listeners:
        if listener["protocol"] != "tcp" or listener["port"] is None:
            continue
        host, port = listener["host"], listener["port"]
        endpoint_key = (host, port)
        if endpoint_key in seen:
            continue
        seen.add(endpoint_key)

        for server_hostname in hostname_candidates(port, config_findings):
            observation = tls_probe(host, port, server_hostname, timeout=timeout)
            if not observation:
                continue
            details = openssl_certificate_details(observation["certificate_der"])
            observed_sni = observation.get("server_hostname", "Not specified")
            matching_config = next((
                finding for finding in config_findings
                if any(
                    value.rsplit(":", 1)[-1].strip("[]").isdigit()
                    and int(value.rsplit(":", 1)[-1].strip("[]")) == port
                    for value in finding.get("listen", "").split()
                )
                and (observed_sni == "Not specified"
                     or observed_sni in finding.get("server_names", "").split())
            ), None)
            results.append({
                "endpoint": listener["address"],
                "process": listener["process"],
                "pid": listener.get("pid"),
                "tls": observation,
                "certificate": details,
                "matching_config": matching_config,
            })
            break
    return results



def certificate_sha256(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest().upper()


def resolve_related_certificate_locations(
    tls_results: list[dict[str, Any]],
    config_findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Resolve presented certificates to exact matching local Linux files.

    A location is emitted only after the file's parsed certificate has the same
    SHA-256 fingerprint as the certificate presented by the live endpoint.
    Failure to resolve a location never suppresses the presented certificate.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding

    wanted: set[str] = set()
    der_by_fp: dict[str, bytes] = {}
    locations_by_fp: dict[str, list[dict[str, Any]]] = {}
    for result in tls_results:
        tls = result.get("tls", {}) or {}
        fp = str(tls.get("fingerprint", "")).replace(":", "").upper()
        der = tls.get("certificate_der")
        if fp and isinstance(der, bytes):
            wanted.add(fp)
            der_by_fp[fp] = der
            locations_by_fp.setdefault(fp, [])
    if not wanted:
        return []

    candidates: dict[str, str] = {}
    # Inspect the owning process command line for explicit certificate options.
    for result in tls_results:
        process_text = str(result.get("process") or "")
        pid_match = re.search(r"\bpid=(\d+)", process_text)
        if not pid_match:
            continue
        cmdline = Path('/proc') / pid_match.group(1) / 'cmdline'
        try:
            args = shlex.split(cmdline.read_bytes().replace(b'\x00', b' ').decode('utf-8', errors='replace'))
        except (OSError, ValueError):
            continue
        i = 0
        while i < len(args):
            option, equals, inline = args[i].partition('=')
            if option.lower() in {'-cert', '-cert_chain', '-certfile', '--cert', '--certificate', '-cafile'}:
                value = inline if equals else (args[i+1] if i+1 < len(args) else '')
                if value and not value.startswith('-'):
                    path = Path(value).expanduser()
                    if path.is_file():
                        candidates[str(path.resolve())] = 'process_argument'
                if not equals:
                    i += 1
            i += 1

    # Config references are candidate locations, not proof of runtime use.
    for finding in config_findings:
        raw = str(finding.get('certificate_path') or '').strip().strip('"\'')
        if not raw or raw.startswith(('(', 'http://', 'https://', '$')):
            continue
        path = Path(raw).expanduser()
        if path.is_file():
            candidates[str(path.resolve())] = 'configuration_reference'

    # Scan bounded common certificate/config roots. Do not scan private-key dirs.
    roots = list(CONFIGURATION_ROOTS) + [
        '/etc/pki/tls/certs', '/usr/local/share/ca-certificates',
        '/usr/share/ca-certificates', '/var/lib/ca-certificates',
        '/etc/letsencrypt/live', '/etc/letsencrypt/archive',
    ]
    for root_text in roots:
        root = Path(root_text)
        if not root.exists():
            continue
        try:
            iterator = [root] if root.is_file() else root.rglob('*')
            for path in iterator:
                try:
                    if (path.is_file() and path.suffix.lower() in CERTIFICATE_SUFFIXES
                            and path.stat().st_size <= 10 * 1024 * 1024
                            and not any(part.lower() in {'private', 'private_keys'} for part in path.parts)):
                        candidates.setdefault(str(path.resolve()), 'certificate_directory_scan')
                except OSError:
                    continue
        except OSError:
            continue

    for path_text, method in candidates.items():
        try:
            raw = Path(path_text).read_bytes()
        except OSError:
            continue
        pem_blocks = re.findall(
            b'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', raw, re.DOTALL
        )
        for blob in (pem_blocks or [raw]):
            try:
                cert = (x509.load_pem_x509_certificate(blob) if pem_blocks
                        else x509.load_der_x509_certificate(blob))
                der = cert.public_bytes(Encoding.DER)
            except (ValueError, TypeError):
                continue
            fp = certificate_sha256(der)
            if fp in wanted:
                location = {'type': 'filesystem', 'path': path_text, 'discovery_method': method}
                if location not in locations_by_fp[fp]:
                    locations_by_fp[fp].append(location)

    return [
        {
            'fingerprint': {'algorithm': 'SHA-256', 'value': fp},
            'certificate_der_b64': base64.b64encode(der_by_fp[fp]).decode('ascii'),
            'locations': sorted(locations_by_fp[fp], key=lambda x: (x.get('path', ''), x.get('discovery_method', ''))),
        }
        for fp in sorted(wanted)
    ]

def format_report(listeners: list[dict[str, Any]],
                  tls_results: list[dict[str, Any]],
                  config_findings: list[dict[str, str]]) -> str:
    """Render a human-readable plain-text report."""
    lines = [
        "CBOM GENERATOR - OBSERVATION REPORT",
        f"Generated: {datetime.now(timezone.utc).astimezone().isoformat()}",
        "=" * 78,
        "",
        f"LISTENING SOCKETS ({len(listeners)})",
        "-" * 78,
    ]

    for item in listeners:
        lines.extend([
            f"Protocol: {item['protocol'].upper()}",
            f"Address:  {item['address']}",
            f"Process:  {item['process']}",
            "-" * 78,
        ])

    lines.extend([
        "",
        f"NGINX CONFIGURATION FINDINGS ({len(config_findings)})",
        "-" * 78,
    ])
    if not config_findings:
        lines.append("No Nginx certificate/key directives were extracted.")
    for finding in config_findings:
        lines.extend([
            f"Config file:       {finding.get('config_file', 'Unknown')}",
            f"Server names:      {finding.get('server_names', 'Unknown')}",
            f"Certificate path:  {finding.get('certificate_path', 'Unknown')}",
            f"Private key path:  {finding.get('private_key_path', 'Unknown')}",
            "-" * 78,
        ])

    lines.extend([
        "",
        f"TLS OBSERVATIONS ({len(tls_results)})",
        "=" * 78,
    ])

    if not tls_results:
        lines.append("No TLS certificates were retrieved from the probed TCP listeners.")

    for index, item in enumerate(tls_results, start=1):
        tls = item["tls"]
        cert = item["certificate"]
        lines.extend([
            "",
            f"[TLS Finding {index}]",
            f"Endpoint:              {item['endpoint']}",
            f"Process:               {item['process']}",
            f"Connection destination:{tls['connect_host']}:{split_host_port(item['endpoint'])[1]}",
            f"SNI hostname:          {tls['server_hostname']}",
            f"TLS version:           {tls['tls_version']}",
            f"Negotiated cipher:     {tls['cipher']}",
            f"Certificate subject:   {cert.get('subject', 'Unavailable')}",
            f"Certificate issuer:    {cert.get('issuer', 'Unavailable')}",
            f"Valid from:            {cert.get('not_before', 'Unavailable')}",
            f"Valid until:           {cert.get('not_after', 'Unavailable')}",
            f"Serial number:         {cert.get('serial', 'Unavailable')}",
            f"Public key algorithm:  {cert.get('public_key_algorithm', 'Unavailable')}",
            f"Public key size:       {cert.get('public_key_size', 'Unavailable')}",
            f"Signature algorithm:   {cert.get('signature_algorithm', 'Unavailable')}",
            f"SHA-256 fingerprint:   {tls['fingerprint_colon']}",
        ])
        matching_config = item.get("matching_config")
        if matching_config:
            lines.extend([
                f"Associated config:  {matching_config.get('config_file', 'Unknown')}",
                f"Configured server:    {matching_config.get('server_names', 'Unknown')}",
                f"Configured cert:      {matching_config.get('certificate_path', 'Unknown')}",
                f"Configured key:       {matching_config.get('private_key_path', 'Unknown')}",
            ])

    lines.extend([
        "",
        "Notes:",
        "- TLS probing records certificates presented by reachable local listeners.",
        "- Certificate trust/validation is not assessed by this module.",
        "- Configured certificate/key paths come from service configuration; files are not opened or matched by Observation.",
        "- Runtime certificate fingerprints identify the certificate presented by the listener, not a local file.",
        "- UDP listeners are enumerated but are not yet protocol-probed.",
        "- Nginx configuration scanning is best-effort and is not a full Nginx parser.",
        "",
    ])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Observe local listening services and TLS certificates."
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=3.0,
        help="Connection timeout per TLS probe in seconds (default: 3)",
    )
    args = parser.parse_args()

    if shutil.which("ss") is None:
        print("Error: 'ss' is not installed. Install iproute2 first.", file=sys.stderr)
        sys.exit(1)

    print("=" * 70)
    print("CBOM GENERATOR - OBSERVATION")
    print("=" * 70)

    listeners = get_listening_sockets()
    print(f"\nFound {len(listeners)} listening sockets:\n")

    for listener in listeners:
        print(f"Protocol: {listener['protocol']}")
        print(f"Address:  {listener['address']}")
        print(f"Process:  {listener['process']}")
        print("-" * 70)

    print("\nInspecting Nginx configuration...")
    config_findings = inspect_nginx_configuration()
    broad_config_findings = inspect_certificate_configuration()

    print(f"Found {len(config_findings)} Nginx configuration finding(s).")

    for finding in config_findings:
        print(f"  Server names: {finding['server_names']}")
        print(f"  Certificate:  {finding['certificate_path']}")
        print(f"  Private key:  {finding['private_key_path']}")

    print("\nProbing TCP listeners for TLS certificates...")
    tls_results = observe_tls(listeners, config_findings, timeout=args.timeout)

    for index, item in enumerate(tls_results, start=1):
        cert = item["certificate"]
        print(f"\n[TLS Finding {index}]")
        print(f"Endpoint:            {item['endpoint']}")
        print(f"Process:             {item['process']}")
        print(f"Subject:             {cert.get('subject', 'Unavailable')}")
        print(f"Issuer:              {cert.get('issuer', 'Unavailable')}")
        print(f"SHA-256 fingerprint: {item['tls']['fingerprint_colon']}")
        matching_config = item.get("matching_config")
        if matching_config:
            print(f"Configured cert:     {matching_config.get('certificate_path', 'Unknown')}")
            print(f"Configured key:      {matching_config.get('private_key_path', 'Unknown')}")
        else:
            print("Configured cert/key: No matching config identified")

    report = format_report(listeners, tls_results, config_findings)
    project_dir = Path(os.environ.get("CBOM_OUTPUT_DIR") or Path(__file__).resolve().parent.parent.parent).expanduser().resolve()
    observations_dir = project_dir / "observations"
    observations_dir.mkdir(parents=True, exist_ok=True)

    # Stable filenames for now: each run replaces the previous run's files.
    stem = f"observation_{socket.gethostname()}"
    report_path = observations_dir / f"{stem}.txt"
    json_path = observations_dir / f"{stem}.json"

    safe_tls_results = []
    for item in tls_results:
        safe_item = dict(item)
        safe_tls = dict(item.get("tls", {}))
        safe_tls.pop("certificate_der", None)
        safe_item["tls"] = safe_tls
        safe_tls_results.append(safe_item)

    related_certificates = resolve_related_certificate_locations(
        tls_results, broad_config_findings
    )
    print(
        "Resolved "
        f"{sum(len(item.get('locations', [])) for item in related_certificates)} "
        "related certificate location(s)."
    )

    observation_data = {
        "schema_version": "1.0",
        "observation_id": stem,
        "hostname": socket.gethostname(),
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "listeners": listeners,
        "nginx_config_findings": config_findings,
        "configuration_findings": broad_config_findings,
        "tls_observations": safe_tls_results,
        "related_certificates": related_certificates,
    }

    try:
        report_path.write_text(report, encoding="utf-8")
        json_path.write_text(
            json.dumps(observation_data, indent=2),
            encoding="utf-8",
        )
        print(f"\nObservation text report saved to: {report_path}")
        print(f"Observation JSON saved to: {json_path}")
    except OSError as exc:
        print(f"\nError writing observation output: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
