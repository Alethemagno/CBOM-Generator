#!/usr/bin/env python3
"""Windows entry point for the CBOM collection pipeline.

Runs observation and certificate discovery, then publishes the two JSON artifacts
that form the client-to-server contract.
"""
from __future__ import annotations

import argparse
import os
import shutil
import socket
import sys
from pathlib import Path

import discovery
import observation


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Collect Windows cryptographic observations and certificate inventory."
    )
    parser.add_argument(
        "--timeout", type=float, default=3.0,
        help="Connection timeout per TLS probe in seconds (default: 3)",
    )
    parser.add_argument(
        "--path", action="append", default=None,
        help="Additional filesystem directory to scan; may be repeated. Built-in defaults remain active.",
    )
    parser.add_argument(
        "--output-dir", default=None,
        help="Writable output directory (defaults to the executable's directory).",
    )
    return parser.parse_args()


def main() -> int:
    if os.name != "nt":
        print("This executable entry point is intended to run on Windows.", file=sys.stderr)
        return 2

    args = parse_arguments()

    if args.output_dir:
        root = Path(args.output_dir).expanduser().resolve()
    elif getattr(sys, "frozen", False):
        # A packaged client is deployed independently of the development
        # repository, so keep its default output beside the executable.
        root = Path(sys.executable).resolve().parent
    else:
        script_dir = Path(__file__).resolve().parent
        # In the repository, this file lives at:
        #   <project-root>/source/client_Windows/windows_client.py
        # Keep collector outputs at the project root, not inside source/.
        if (
            script_dir.name.lower() == "client_windows"
            and script_dir.parent.name.lower() == "source"
        ):
            root = script_dir.parent.parent
        else:
            # Supports running a copied standalone script during development.
            root = script_dir
    root.mkdir(parents=True, exist_ok=True)
    os.environ["CBOM_OUTPUT_DIR"] = str(root)
    # discovery.py resolves these paths at import time; update them after
    # parsing --output-dir so both collectors write into the same root.
    discovery.PROJECT_DIR = root
    discovery.OBSERVATIONS_DIR = root / "observations"
    discovery.DISCOVERIES_DIR = root / "discoveries"

    hostname = socket.gethostname()
    observations_dir = root / "observations"
    discoveries_dir = root / "discoveries"
    export_dir = root / f"transfer-{hostname}"
    transfer_observations = export_dir / "observations"
    transfer_discoveries = export_dir / "discoveries"
    for directory in (
        observations_dir, discoveries_dir,
        transfer_observations, transfer_discoveries,
    ):
        directory.mkdir(parents=True, exist_ok=True)

    expected = [
        observations_dir / f"observation_{hostname}.json",
        discoveries_dir / f"discovery_{hostname}.json",
    ]
    # Remove previous outputs before execution; never transfer stale results.
    for path in expected:
        path.unlink(missing_ok=True)

    print("=== CBOM Windows collection pipeline ===")
    print(f"Host: {hostname}")
    print(f"Output root: {root}")

    # Call the same collector functions used by the source scripts. Only the
    # platform-dependent collection operations differ on Windows.
    try:
        sys.argv = ["observation.py", "--timeout", str(args.timeout)]
        observation.main()

        discovery_args = ["discovery.py"]
        for path in args.path or []:
            discovery_args.extend(["--path", path])
        sys.argv = discovery_args
        discovery.main()
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        if code:
            print(f"Collection stage failed with exit code {code}.", file=sys.stderr)
            return code
    for path in expected:
        if not path.is_file() or path.stat().st_size == 0:
            print(f"ERROR: fresh output was not produced: {path}", file=sys.stderr)
            return 1

    shutil.copy2(expected[0], transfer_observations / expected[0].name)
    shutil.copy2(expected[1], transfer_discoveries / expected[1].name)

    print("\nWindows collection completed.")
    print(f"Observation JSON: {expected[0]}")
    print(f"Discovery JSON: {expected[1]}")
    print(f"Transfer directory: {export_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
