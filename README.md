# CyberTracker2026

Network host tracker application with GUI. Scans local subnet, tracks hosts by MAC address, and detects IP changes.

## Features

- Subnet scanning with ping sweep
- MAC address tracking across reboots
- IP change detection
- Host status persistence (active/inactive/suspect)
- GUI interface with real-time updates

## Build Artifacts

PyInstaller executable (`dist/CyberTracker2026.exe`) included in this repo.

## Source

- `network_tracker.py` — Main application source
- `CyberTracker2026.spec` — PyInstaller build configuration
- `dist/` — Compiled executables
- `build/` — Build artifacts (can be ignored)

## Usage

```bash
python network_tracker.py
```

Or run the compiled executable:
```bash
./dist/CyberTracker2026.exe
```

## Data Storage

Host data is stored locally in `network_hosts.json` for persistent tracking between runs. This file is generated at runtime and ignored by Git; do not commit real network inventories.


## Development checks

The application uses Python's standard library. Run the lightweight regression suite with:

```bash
python -m unittest discover -s tests -v
python -m compileall -q network_tracker.py tests
```
