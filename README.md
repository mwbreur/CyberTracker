# CyberTracker2026

Network host tracker with a desktop GUI (version 1.0.0 — see
[CHANGELOG.md](CHANGELOG.md)). It scans your local subnet, tracks
hosts by MAC address, and detects IP changes between runs — so you can see
what is on your network and what changed since last time.

> Only scan networks you own or are authorised to assess.

## Quick start

### Windows executable (no Python needed)

Download `CyberTracker2026.exe` from the
[latest GitHub Release](https://github.com/mwbreur/CyberTracker/releases/latest)
and run it. The exe is unsigned, so Windows SmartScreen may warn on first
run; each release lists a SHA-256 checksum you can verify against.

Until the first release is published, the same build is committed in this
repo — download or clone and run:

```text
dist\CyberTracker2026.exe
```

That is the one to use. The other two executables in `dist/` are older
experimental builds kept for reference (see [Executables](#executables)) —
you do not need them.

### From source (Windows, macOS, Linux)

Requires Python 3.10+ with Tkinter (included with most Python installers;
on Debian/Ubuntu: `sudo apt install python3-tk`). The app itself uses only
the Python standard library — nothing to `pip install`.

```bash
git clone https://github.com/mwbreur/CyberTracker.git
cd CyberTracker
python network_tracker.py
```

If Tkinter is unavailable the app falls back to a CLI mode and logs a
warning. Scanning relies on system tools (`ping`, ARP table), so results
can differ slightly per platform and may need the usual firewall prompts
allowed on first run.

Useful flags (also `python network_tracker.py --help`):

```bash
python network_tracker.py --version            # print version and exit
python network_tracker.py --subnet 10.0.0.0/24 # prefill the GUI target
python network_tracker.py --cli --subnet 192.168.1  # CLI sweep, no GUI
```

An invalid subnet is rejected with an error explaining the expected
format — the app never silently scans a different network than the one
you typed.

## Features

- Subnet scanning with ping sweep (defaults to your local /24; editable in the GUI)
- MAC address tracking across reboots
- IP change detection
- Host status persistence (active/inactive/suspect)
- Port & service probing with banner grabbing
- UPnP/SSDP discovery
- GUI with real-time updates, plus JSON/CSV export

## Executables

`dist/` contains three PyInstaller builds (~12 MB each). They are **not**
three editions of the app:

| File | What it is |
|---|---|
| `CyberTracker2026.exe` | **The current build — run this one.** Matches `CyberTracker2026.spec`. |
| `CyberTracker2026-test.exe` | An older test build. Kept for reference; not documented or supported. |
| `CyberTracker2026double ports.exe` | An older experimental build (the name suggests a port-scanning variant; its exact differences from the main build are not recorded). Not supported. |

New builds are published as
[GitHub Releases](https://github.com/mwbreur/CyberTracker/releases) assets
instead of being committed to `dist/`, so clones stay small and each build
is tied to a version (see [docs/RELEASING.md](docs/RELEASING.md)).
`.gitignore` ignores new `dist/*.exe` files; the three builds already
tracked stay in the repo until the first release asset is verified and
they are deliberately removed.

To build the executable yourself (Windows):

```bash
pip install pyinstaller
pyinstaller CyberTracker2026.spec
```

## Source layout

- `network_tracker.py` — main application (GUI + scanning); `__version__`
  there is the single source of truth for the app version
- `CHANGELOG.md` / `docs/RELEASING.md` — version history and release steps
- `CyberTracker2026.spec` — PyInstaller build configuration
- `tests/` — regression tests
- `dist/` — committed Windows builds (see above)
- `build/` — PyInstaller intermediates (ignored by Git)

## Data storage

Host data is stored locally in `network_hosts.json` next to where you run
the app, so tracking persists between runs. Runtime files
(`network_hosts.json`, `network_tracker.log`) are ignored by Git — do not
commit real network inventories.

## Development checks

```bash
python -m unittest discover -s tests -v
python -m compileall -q network_tracker.py tests
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to report bugs and propose
changes, and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community
standards.

## Support

CyberTracker is a hobby project, free to use. If it is useful to you and you would like to chip in towards the time and hosting behind it, you can do so via [PayPal](https://paypal.me/MichielBreur) — entirely optional, and always appreciated.

## Security

Please see [SECURITY.md](SECURITY.md) for private vulnerability reporting and safe-testing guidance.

## License

[MIT](LICENSE) — you may use, copy, modify and redistribute this software,
provided the copyright and permission notice are retained. It is provided
"as is", without warranty of any kind.
