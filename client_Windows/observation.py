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
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import json
from cryptography import x509
import platform
import os

DEFAULT_REPORT = Path("observation_report.txt")
CERTIFICATE_SUFFIXES = {".crt", ".cer", ".pem", ".cert", ".der"}


CONFIGURATION_ROOTS = (
    [r"C:\ProgramData\nginx", r"C:\nginx\conf",
     r"C:\Apache24\conf", r"C:\Program Files\Apache Software Foundation",
     r"C:\ProgramData\Apache Software Foundation", r"C:\ProgramData\Postfix",
     r"C:\ProgramData\OpenSSL", r"C:\Windows\System32\inetsrv\config"]
    if platform.system() == "Windows" else
    ["/etc/nginx", "/etc/apache2", "/etc/haproxy",
     "/etc/postfix", "/etc/dovecot", "/etc/ssl"]
)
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


def inspect_windows_ssl_bindings() -> list[dict[str, Any]]:
    """Collect Windows HTTP.sys SSL bindings without exporting private material.

    `netsh http show sslcert` exposes the certificate thumbprint and store used
    by HTTP.sys. The thumbprint is SHA-1 on Windows; it is not a certificate
    fingerprint suitable for cryptographic-strength assessment. It is retained
    only as a lookup key for the Windows certificate store.
    """
    if platform.system() != "Windows":
        return []

    output = run_command(
        ["netsh.exe", "http", "show", "sslcert"],
        timeout=20,
    )
    if not output:
        output = run_command(
            ["netsh", "http", "show", "sslcert"],
            timeout=20,
        )
    if not output:
        print("Warning: could not query Windows HTTP.sys SSL bindings.", file=sys.stderr)
        return []

    # netsh emits one block per IP:port or hostname:port binding. Support the
    # English labels and common Spanish Windows labels; unknown localized output
    # is safely ignored rather than guessed.
    header_matches = list(re.finditer(
        r"(?im)^\s*(IP:port|Hostname:port|IP:puerto|Dirección IP:puerto|Nombre de host:puerto)\s*:\s*(.*?)\s*$",
        output,
    ))
    findings: list[dict[str, Any]] = []
    for index, header in enumerate(header_matches):
        kind_label, binding_value = header.group(1), header.group(2)
        block_end = header_matches[index + 1].start() if index + 1 < len(header_matches) else len(output)
        block = output[header.end():block_end]

        def field(pattern: str) -> str:
            match = re.search(pattern, block, flags=re.IGNORECASE | re.MULTILINE)
            return match.group(1).strip() if match else ""

        thumbprint = field(r"^\s*(?:Certificate Hash|Hash del certificado|Huella digital del certificado)\s*:\s*([0-9a-fA-F ]+)")
        store = field(r"^\s*(?:Certificate Store Name|Nombre del almac[eé]n de certificados|Nombre del almacén de certificados)\s*:\s*([^\r\n]+)")
        app_id = field(r"^\s*(?:Application ID|Id. de aplicación|Id de aplicación)\s*:\s*([^\r\n]+)")
        thumbprint = re.sub(r"[^0-9a-fA-F]", "", thumbprint).upper()
        store = store.strip().strip('"')
        binding_value = binding_value.strip()
        if not thumbprint or not binding_value:
            continue

        is_hostname = "hostname" in kind_label.lower() or "nombre de host" in kind_label.lower()
        # Keep the native store path in the same form as Discovery's Windows
        # certificate-store paths so its existing path correlation can match it.
        store_name = store or "My"
        canonical_stores = {
            "MY": "My", "ROOT": "Root", "CA": "CA",
            "AUTHROOT": "AuthRoot", "TRUSTEDPEOPLE": "TrustedPeople",
            "TRUSTEDPUBLISHER": "TrustedPublisher",
        }
        store_name = canonical_stores.get(store_name.upper(), store_name)
        certificate_path = f"WindowsCertStore:Cert:\\LocalMachine\\{store_name}\\{thumbprint}"
        findings.append({
            "source_type": "windows_http_ssl_binding",
            "config_file": "Windows HTTP.sys SSL bindings",
            "directive": "http.sys_ssl_binding",
            "binding_type": "hostname_port" if is_hostname else "ip_port",
            "binding": binding_value,
            "ip_port": "" if is_hostname else binding_value,
            "hostname_port": binding_value if is_hostname else "",
            "certificate_thumbprint": thumbprint,
            "certificate_store_name": store_name,
            "certificate_path": certificate_path,
            "application_id": app_id,
        })

    # Deduplicate repeated output while preserving order.
    unique: dict[tuple[str, str, str], dict[str, Any]] = {}
    for finding in findings:
        key = (finding["binding_type"], finding["binding"], finding["certificate_thumbprint"])
        unique[key] = finding
    return list(unique.values())


def windows_binding_sni_for_endpoint(bindings: list[dict[str, Any]],
                                     port: int) -> list[str]:
    """Return hostnames from HTTP.sys hostname:port bindings for a port."""
    names: list[str] = []
    for finding in bindings:
        if finding.get("binding_type") != "hostname_port":
            continue
        value = str(finding.get("hostname_port", ""))
        if ":" not in value:
            continue
        hostname, port_text = value.rsplit(":", 1)
        if port_text.isdigit() and int(port_text) == port:
            hostname = hostname.strip("[] ")
            if hostname and hostname not in names:
                names.append(hostname)
    return names


def windows_binding_matches_listener(binding: dict[str, Any],
                                     listener: dict[str, Any]) -> bool:
    """Match a Windows SSL binding to a local listener conservatively by port/address."""
    port = listener.get("port")
    if not isinstance(port, int):
        return False
    value = str(binding.get("binding", ""))
    if ":" not in value:
        return False
    host_part, port_part = value.rsplit(":", 1)
    if not port_part.isdigit() or int(port_part) != port:
        return False
    if binding.get("binding_type") == "hostname_port":
        # A hostname binding is relevant to a local listener on that port; the
        # SNI hostname is tried separately during probing.
        return True
    host_part = host_part.strip("[]")
    listener_host = str(listener.get("host", "")).strip("[]")
    return host_part in ("0.0.0.0", "::", "*", listener_host)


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
    """Return local listening TCP/UDP sockets using the native OS mechanism."""
    if platform.system() == "Windows":
        return get_windows_listening_sockets()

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
        listeners.append({
            "protocol": protocol,
            "address": local_address,
            "host": host,
            "port": port,
            "process": process_info or "Unknown",
        })

    return listeners


def get_windows_listening_sockets() -> list[dict[str, Any]]:
    """Use Windows networking cmdlets to collect listener metadata as JSON."""
    script = r'''
$items = @()
try {
  Get-NetTCPConnection -State Listen -ErrorAction Stop | ForEach-Object {
    $proc = "Unknown"
    try { $proc = (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch {}
    $items += [pscustomobject]@{ protocol = "tcp"; address = "$($_.LocalAddress):$($_.LocalPort)"; host = $_.LocalAddress; port = [int]$_.LocalPort; process = $proc; pid = [int]$_.OwningProcess }
  }
} catch {}
try {
  Get-NetUDPEndpoint -ErrorAction Stop | ForEach-Object {
    $proc = "Unknown"
    try { $proc = (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch {}
    $items += [pscustomobject]@{ protocol = "udp"; address = "$($_.LocalAddress):$($_.LocalPort)"; host = $_.LocalAddress; port = [int]$_.LocalPort; process = $proc; pid = [int]$_.OwningProcess }
  }
} catch {}
ConvertTo-Json -InputObject @($items) -Depth 4 -Compress
'''
    command = [
        "powershell.exe", "-NoProfile", "-NonInteractive",
        "-ExecutionPolicy", "Bypass", "-Command", script,
    ]
    output = run_command(command, timeout=20)
    if not output:
        output = run_command([
            "pwsh.exe", "-NoProfile", "-NonInteractive",
            "-Command", script,
        ], timeout=20)
    if not output:
        print("Warning: could not enumerate Windows listeners; PowerShell networking cmdlets were unavailable or access was denied.", file=sys.stderr)
        return []
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        print("Warning: Windows listener command returned invalid JSON.", file=sys.stderr)
        return []
    if isinstance(data, dict):
        data = [data]
    listeners = []
    for item in data if isinstance(data, list) else []:
        try:
            listeners.append({
                "protocol": str(item.get("protocol", "unknown")).lower(),
                "address": str(item.get("address", "")),
                "host": str(item.get("host", "")),
                "port": int(item.get("port")),
                "process": str(item.get("process") or "Unknown"),
                "pid": int(item.get("pid")) if item.get("pid") is not None else None,
            })
        except (TypeError, ValueError):
            continue
    unique = {}
    for item in listeners:
        unique[(item["protocol"], item["host"], item["port"], item["process"])] = item
    return list(unique.values())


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
    """Extract readable certificate fields, preferring OpenSSL with a Python fallback."""
    if shutil.which("openssl") is None:
        return cryptography_certificate_details(der_cert)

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
            return cryptography_certificate_details(der_cert)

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
        return cryptography_certificate_details(der_cert)


def cryptography_certificate_details(der_cert: bytes) -> dict[str, str]:
    """Parse peer certificate metadata without requiring an OpenSSL executable."""
    try:
        cert = x509.load_der_x509_certificate(der_cert)
        public_key = cert.public_key()
        key_type = type(public_key).__name__
        if "RSA" in key_type:
            key_algorithm = "rsaEncryption"
        elif "EllipticCurve" in key_type or "ECDSA" in key_type:
            key_algorithm = "id-ecPublicKey"
        elif "Ed25519" in key_type:
            key_algorithm = "ED25519"
        elif "Ed448" in key_type:
            key_algorithm = "ED448"
        elif "DSA" in key_type:
            key_algorithm = "dsa"
        else:
            key_algorithm = key_type
        signature_oid = cert.signature_algorithm_oid
        signature_name = getattr(signature_oid, "_name", None) or signature_oid.dotted_string
        result = {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "not_before": cert.not_valid_before_utc.strftime("%b %d %H:%M:%S %Y GMT"),
            "not_after": cert.not_valid_after_utc.strftime("%b %d %H:%M:%S %Y GMT"),
            "serial": format(cert.serial_number, "X"),
            "public_key_algorithm": key_algorithm,
            "signature_algorithm": signature_name,
        }
        key_size = getattr(public_key, "key_size", None)
        if key_size:
            result["public_key_size"] = f"{key_size} bit"
        return result
    except (ValueError, TypeError, AttributeError):
        return {}


def nginx_config_files() -> list[Path]:
    """Return common Linux or Windows Nginx configuration files."""
    if platform.system() == "Windows":
        roots = [Path(r"C:\nginx\conf"), Path(r"C:\ProgramData\nginx\conf")]
        candidates = [root / "nginx.conf" for root in roots]
        directories = roots
    else:
        roots = [Path("/etc/nginx")]
        candidates = [Path("/etc/nginx/nginx.conf")]
        directories = [Path("/etc/nginx/conf.d"), Path("/etc/nginx/sites-enabled")]

    for directory in directories:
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
                timeout: float = 3.0,
                windows_bindings: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Probe TCP listeners and associate observations with config by port/SNI.

    Local certificate file correlation is performed separately by
    resolve_related_certificate_locations().
    """
    results: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    windows_bindings = windows_bindings or []

    for listener in listeners:
        if listener["protocol"] != "tcp" or listener["port"] is None:
            continue
        host, port = listener["host"], listener["port"]
        endpoint_key = (host, port)
        if endpoint_key in seen:
            continue
        seen.add(endpoint_key)

        sni_candidates = hostname_candidates(port, config_findings)
        for binding_hostname in windows_binding_sni_for_endpoint(windows_bindings, port):
            if binding_hostname not in sni_candidates:
                sni_candidates.insert(0, binding_hostname)
        for server_hostname in sni_candidates:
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
            if matching_config is None:
                matching_config = next((
                    finding for finding in windows_bindings
                    if windows_binding_matches_listener(finding, listener)
                    and (
                        finding.get("binding_type") != "hostname_port"
                        or observed_sni == str(finding.get("hostname_port", "")).rsplit(":", 1)[0]
                    )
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


def _wsl_running_distributions() -> list[str]:
    """Return only WSL distributions that are already running."""
    try:
        result = subprocess.run(
            ["wsl.exe", "--list", "--running", "--quiet"],
            capture_output=True, timeout=15, check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError):
        return []
    raw = result.stdout or b""
    if b"\x00" in raw[:100]:
        output = raw.decode("utf-16le", errors="replace")
    else:
        output = raw.decode("utf-8", errors="replace")
    return [line.strip().replace("\x00", "") for line in output.splitlines()
            if line.strip().replace("\x00", "")]


def _wsl_processes_with_certificate_arguments(distribution: str) -> list[dict[str, Any]]:
    """Read accessible process command lines from one already-running WSL distro."""
    scanner = r"""
import glob, json
items = []
for filename in glob.glob("/proc/[0-9]*/cmdline"):
    try:
        raw = open(filename, "rb").read()
    except OSError:
        continue
    argv = [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]
    if not argv:
        continue
    lowered = {arg.lower().split("=", 1)[0] for arg in argv}
    cert_options = {
        "-cert", "-cert_chain", "-certfile", "--cert", "--certificate",
        "-cafile", "--cafile", "--ca-file"
    }
    if lowered.intersection(cert_options):
        try:
            pid = int(filename.split("/")[2])
        except (ValueError, IndexError):
            continue
        items.append({"pid": pid, "argv": argv})
print(json.dumps(items, separators=(",", ":")))
"""
    try:
        result = subprocess.run(
            ["wsl.exe", "-d", distribution, "--", "python3", "-c", scanner],
            capture_output=True, timeout=20, check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError):
        return []
    if result.returncode != 0 or not result.stdout:
        return []
    try:
        payload = json.loads(result.stdout.decode("utf-8", errors="replace"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return []
    return payload if isinstance(payload, list) else []


def _wsl_process_matches_port(argv: list[str], port: int) -> bool:
    """Avoid associating an unrelated WSL process with a Windows wslrelay port."""
    port_options = {"-accept", "-port", "--port", "-p", "--listen-port", "--listen", "-listen"}
    for index, arg in enumerate(argv):
        lowered = str(arg).lower()
        option, equals, value = lowered.partition("=")
        if option in port_options:
            candidate = value if equals else (str(argv[index + 1]).strip() if index + 1 < len(argv) else "")
            if candidate.isdigit() and int(candidate) == port:
                return True
            suffix = candidate.rsplit(":", 1)[-1]
            if suffix.isdigit() and int(suffix) == port:
                return True
        if re.search(rf"(?:^|[:=]){port}(?:$|[/,])", str(arg)):
            return True
    return False


def _wsl_read_file(distribution: str, path_text: str) -> bytes | None:
    """Read a WSL file as base64 without interpreting its path through a shell."""
    reader = "import base64,sys; print(base64.b64encode(open(sys.argv[1],'rb').read()).decode('ascii'))"
    try:
        result = subprocess.run(
            ["wsl.exe", "-d", distribution, "--", "python3", "-c", reader, path_text],
            capture_output=True, timeout=15, check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError):
        return None
    if result.returncode != 0:
        return None
    try:
        return base64.b64decode(result.stdout.strip(), validate=True)
    except (ValueError, TypeError):
        return None


def resolve_related_certificate_locations(tls_results: list[dict[str, Any]], config_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Resolve local certificate locations by exact DER SHA-256 fingerprint."""
    wanted = {str(item.get("tls", {}).get("fingerprint", "")).replace(":", "").upper() for item in tls_results}
    wanted.discard("")
    if not wanted:
        return []
    locations_by_fp = {fp: [] for fp in wanted}
    der_by_fp = {}
    # The presented certificate itself is always included, even if no local
    # filesystem/store location can be resolved for it.
    for tls_item in tls_results:
        tls = tls_item.get("tls", {})
        fp = str(tls.get("fingerprint", "")).replace(":", "").upper()
        der = tls.get("certificate_der")
        if fp in wanted and isinstance(der, bytes):
            der_by_fp[fp] = der
    candidates = {}
    # Inspect owning process command lines for explicit certificate options.
    # Linux exposes /proc/<pid>/cmdline; Windows exposes Win32_Process.CommandLine.
    process_arguments = []
    if platform.system() == "Windows":
        pids = sorted({
            int(item["pid"]) for item in tls_results
            if item.get("pid") is not None and str(item.get("pid")).isdigit()
        })
        if pids:
            pid_list = ",".join(str(pid) for pid in pids)
            ps_script = f"""
$targetPids = @({pid_list})
$items = @()
foreach ($targetPid in $targetPids) {{
  try {{
    $process = Get-CimInstance Win32_Process -Filter "ProcessId = $targetPid" -ErrorAction Stop
    if ($process -and $process.CommandLine) {{ $items += [pscustomobject]@{{ pid=[int]$targetPid; command_line=$process.CommandLine }} }}
  }} catch {{}}
}}
ConvertTo-Json -InputObject @($items) -Depth 3 -Compress
"""
            output = run_command(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_script], timeout=30)
            if not output:
                output = run_command(["pwsh.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script], timeout=30)
            if output:
                try:
                    payload = json.loads(output)
                    if isinstance(payload, dict): payload = [payload]
                    process_arguments = [str(item.get("command_line", "")) for item in payload if isinstance(item, dict)]
                except json.JSONDecodeError:
                    print("Warning: Windows process command-line lookup returned invalid JSON.", file=sys.stderr)
    else:
        for tls_item in tls_results:
            pid = tls_item.get("pid")
            if pid is None:
                pid_match = re.search(r"\bpid=(\d+)", str(tls_item.get("process") or ""))
                pid = pid_match.group(1) if pid_match else None
            if not pid:
                continue
            cmdline_path = Path("/proc") / str(pid) / "cmdline"
            try:
                raw_cmdline = cmdline_path.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
                process_arguments.append(raw_cmdline)
            except OSError:
                continue

    # WSL2 services appear to Windows as wslrelay listeners. Inspect only
    # already-running distributions and only accessible process command lines.
    # No sudo is used and stopped distributions are never started by this scan.
    wsl_candidates: list[tuple[str, str, bytes]] = []
    if platform.system() == "Windows":
        wsl_ports = set()
        for item in tls_results:
            if str(item.get("process", "")).lower() == "wslrelay":
                _, endpoint_port = split_host_port(str(item.get("endpoint", "")))
                if endpoint_port:
                    wsl_ports.add(endpoint_port)

        for distribution in _wsl_running_distributions() if wsl_ports else []:
            for process in _wsl_processes_with_certificate_arguments(distribution):
                argv = process.get("argv")
                if not isinstance(argv, list) or not argv:
                    continue
                if not any(_wsl_process_matches_port(argv, port) for port in wsl_ports):
                    continue
                index = 0
                while index < len(argv):
                    arg = str(argv[index]).strip().strip('"')
                    option, equals, inline_value = arg.partition("=")
                    if option.lower() in {
                        "-cert", "-cert_chain", "-certfile", "--cert",
                        "--certificate", "-cafile", "--cafile", "--ca-file",
                    }:
                        value = inline_value if equals else (
                            str(argv[index + 1]) if index + 1 < len(argv) else ""
                        )
                        value = value.strip().strip('"')
                        if value.startswith("/") and not value.startswith("-"):
                            raw = _wsl_read_file(distribution, value)
                            if raw:
                                wsl_candidates.append((distribution, value, raw))
                        if not equals:
                            index += 1
                    index += 1

    for command_line in process_arguments:
        try:
            args = shlex.split(command_line, posix=(platform.system() != "Windows"))
        except ValueError:
            args = command_line.split()
        args = [arg.strip().strip('"') for arg in args]
        index = 0
        while index < len(args):
            arg = args[index]
            option, equals, inline_value = arg.partition("=")
            if option.lower() in {"-cert", "-cert_chain", "-certfile", "--cert", "--certificate", "-cafile"}:
                value = inline_value if equals else (args[index + 1] if index + 1 < len(args) else "")
                value = str(value).strip().strip('"')
                if value and not value.startswith("-"):
                    candidate = Path(value).expanduser()
                    if candidate.is_file():
                        candidates[str(candidate)] = "process_argument"
                if not equals:
                    index += 1
            index += 1
    for finding in config_findings:
        raw_path = str(finding.get("certificate_path") or "").strip().strip("\"'")
        if not raw_path or raw_path.startswith("(") or raw_path.startswith(("http://", "https://", "$")):
            continue
        path = Path(raw_path).expanduser()
        if path.is_file():
            candidates[str(path)] = "configuration_reference"
    for root_text in CONFIGURATION_ROOTS:
        root = Path(root_text)
        if not root.exists():
            continue
        try:
            paths = [root] if root.is_file() else root.rglob("*")
            for path in paths:
                try:
                    if path.is_file() and path.suffix.lower() in CERTIFICATE_SUFFIXES:
                        candidates.setdefault(str(path), "configuration_root_scan")
                except OSError:
                    continue
        except OSError:
            continue
    from cryptography.hazmat.primitives.serialization import Encoding
    for path_text, method in candidates.items():
        try:
            raw = Path(path_text).read_bytes()
        except OSError:
            continue
        blocks = re.findall(b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", raw, re.DOTALL)
        for blob in (blocks or [raw]):
            try:
                cert = x509.load_pem_x509_certificate(blob) if blocks else x509.load_der_x509_certificate(blob)
                der = cert.public_bytes(Encoding.DER)
            except (ValueError, TypeError):
                continue
            fp = certificate_sha256(der)
            if fp in wanted:
                der_by_fp[fp] = der
                loc = {"type": "filesystem", "path": path_text, "discovery_method": method}
                if loc not in locations_by_fp[fp]:
                    locations_by_fp[fp].append(loc)
    # Match WSL certificate files by exact DER SHA-256 fingerprint.
    # Only public certificate paths are exported; private-key options are ignored.
    for distribution, path_text, raw in wsl_candidates:
        blocks = re.findall(b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", raw, re.DOTALL)
        for blob in (blocks or [raw]):
            try:
                cert = x509.load_pem_x509_certificate(blob) if blocks else x509.load_der_x509_certificate(blob)
                der = cert.public_bytes(Encoding.DER)
            except (ValueError, TypeError):
                continue
            fp = certificate_sha256(der)
            if fp in wanted:
                der_by_fp[fp] = der
                loc = {
                    "type": "filesystem",
                    "path": path_text,
                    "discovery_method": "wsl_process_argument",
                    "wsl_distribution": distribution,
                }
                if loc not in locations_by_fp[fp]:
                    locations_by_fp[fp].append(loc)

    if platform.system() == "Windows":
        ps_script = r"""
$stores = @('Cert:\CurrentUser\My','Cert:\CurrentUser\Root','Cert:\CurrentUser\CA','Cert:\LocalMachine\My','Cert:\LocalMachine\Root','Cert:\LocalMachine\CA')
$items = @()
foreach ($store in $stores) {
  try { Get-ChildItem -Path $store -ErrorAction Stop | ForEach-Object {
    try {
      $der = $_.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
      $hasher = [System.Security.Cryptography.SHA256]::Create()
      $sha256 = ([BitConverter]::ToString($hasher.ComputeHash($der))).Replace("-", "")
      $hasher.Dispose()
      $items += [pscustomobject]@{ fingerprint=$sha256; store=$store; thumbprint=$_.Thumbprint; friendly_name=$_.FriendlyName; subject=$_.Subject; has_private_key=[bool]$_.HasPrivateKey; der_b64=[Convert]::ToBase64String($der) }
    } catch {}
  }} catch {}
}
ConvertTo-Json -InputObject @($items) -Depth 4 -Compress
"""
        output = run_command(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_script], timeout=60)
        if not output:
            output = run_command(["pwsh.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script], timeout=60)
        if output:
            try:
                items = json.loads(output)
                if isinstance(items, dict): items = [items]
                for item in items if isinstance(items, list) else []:
                    fp = str(item.get("fingerprint", "")).upper()
                    if fp not in wanted: continue
                    try: der = base64.b64decode(item["der_b64"], validate=True)
                    except (KeyError, ValueError, TypeError): continue
                    der_by_fp[fp] = der
                    store_path = f"WindowsCertStore:{item.get('store', 'Unknown')}\\{item.get('thumbprint', '')}"
                    locations_by_fp[fp].append({"type": "windows_certificate_store", "path": store_path, "store": item.get("store"), "thumbprint": item.get("thumbprint"), "friendly_name": item.get("friendly_name"), "subject": item.get("subject"), "has_private_key": bool(item.get("has_private_key"))})
            except json.JSONDecodeError:
                print("Warning: Windows certificate-store lookup returned invalid JSON.", file=sys.stderr)
    return [{"fingerprint": {"algorithm": "SHA-256", "value": fp}, "certificate_der_b64": base64.b64encode(der_by_fp[fp]).decode("ascii"), "locations": locations_by_fp[fp]} for fp in sorted(wanted) if fp in der_by_fp]


def format_report(listeners: list[dict[str, Any]],
                  tls_results: list[dict[str, Any]],
                  config_findings: list[dict[str, str]],
                  windows_bindings: list[dict[str, Any]] | None = None) -> str:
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

    windows_bindings = windows_bindings or []
    lines.extend([
        "",
        f"WINDOWS HTTP.SYS SSL BINDINGS ({len(windows_bindings)})",
        "-" * 78,
    ])
    if not windows_bindings:
        lines.append("No Windows HTTP.sys SSL bindings were identified.")
    for finding in windows_bindings:
        lines.extend([
            f"Binding:             {finding.get('binding', 'Unknown')}",
            f"Binding type:        {finding.get('binding_type', 'Unknown')}",
            f"Certificate store:   {finding.get('certificate_store_name', 'Unknown')}",
            f"Certificate path:    {finding.get('certificate_path', 'Unknown')}",
            f"Certificate thumbprint (SHA-1 lookup only): {finding.get('certificate_thumbprint', 'Unknown')}",
            f"Application ID:      {finding.get('application_id', 'Unknown')}",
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
        "- Related certificate locations are included only when a local certificate file matches the presented SHA-256 fingerprint.",
        "- WSL2 paths are resolved from accessible process arguments in already-running distributions; private-key paths are never exported.",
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

    if platform.system() == "Linux" and shutil.which("ss") is None:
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
    windows_bindings = inspect_windows_ssl_bindings() if platform.system() == "Windows" else []
    broad_config_findings.extend(windows_bindings)

    print(f"Found {len(config_findings)} Nginx configuration finding(s).")
    if platform.system() == "Windows":
        print(f"Found {len(windows_bindings)} Windows HTTP.sys SSL binding(s).")

    for finding in config_findings:
        print(f"  Server names: {finding['server_names']}")
        print(f"  Certificate:  {finding['certificate_path']}")
        print(f"  Private key:  {finding['private_key_path']}")

    print("\nProbing TCP listeners for TLS certificates...")
    tls_results = observe_tls(
        listeners, config_findings, timeout=args.timeout,
        windows_bindings=windows_bindings,
    )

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

    report = format_report(
        listeners, tls_results, config_findings,
        windows_bindings=windows_bindings,
    )
    project_dir = Path(os.environ.get("CBOM_OUTPUT_DIR") or (
        Path(sys.executable).resolve().parent if getattr(sys, "frozen", False)
        else Path(__file__).resolve().parent
    ))
    observations_dir = project_dir / "observations"
    observations_dir.mkdir(parents=True, exist_ok=True)

    # Stable filenames for now: each run replaces the previous run's files.
    stem = f"observation_{socket.gethostname()}"
    report_path = observations_dir / f"{stem}.txt"
    json_path = observations_dir / f"{stem}.json"

    related_certificates = resolve_related_certificate_locations(tls_results, broad_config_findings)
    print(f"Resolved {sum(len(x.get('locations', [])) for x in related_certificates)} related certificate location(s).")

    safe_tls_results = []
    for item in tls_results:
        safe_item = dict(item)
        safe_tls = dict(item.get("tls", {}))
        safe_tls.pop("certificate_der", None)
        safe_item["tls"] = safe_tls
        safe_tls_results.append(safe_item)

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
