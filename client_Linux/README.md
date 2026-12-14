# Linux Client

Install dependencies with `python3 -m pip install -r requirements.txt`. Run `sudo ./run_client.sh` from any working directory. The launcher runs Observation and Discovery, validates fresh per-host JSON outputs, and publishes them under `transfer-HOSTNAME/`.

The launcher accepts `--timeout SECONDS`, repeated `--path DIRECTORY`, `--output-dir DIRECTORY`, and `--python EXECUTABLE`, matching the Windows client options. Optional environment variables are `PYTHON`, `TLS_TIMEOUT`, `OUTPUT_ROOT`, and `SEARCH_PATHS` (space-separated additional Discovery roots). When no custom paths are supplied, all built-in Linux defaults remain enabled.

Run Observation with root privileges for the best process metadata. Linux UDP sockets are enumerated but not actively probed.
