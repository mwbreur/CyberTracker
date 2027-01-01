# Releasing CyberTracker

Builds are published as **GitHub Releases** assets, not committed to
`dist/` (the three historical `.exe` files already tracked stay until
they are deliberately removed — see "Retiring the committed executables"
below). The automation that maintains this repo cannot create releases
or tags, so cutting a release is a short manual checklist.

## Checklist for v1.0.0

1. **Version** — `__version__` in `network_tracker.py` is already
   `1.0.0`, and `CHANGELOG.md` has the matching entry. For future
   releases, bump both together (a test checks the changelog mentions
   the current version).
2. **Build the exe** (Windows):
   ```powershell
   pip install pyinstaller
   pyinstaller CyberTracker2026.spec
   ```
   This produces `dist\CyberTracker2026.exe`. Run it once: the title bar
   should show `v1.0.0`, and typing garbage into **Target Subnet** and
   pressing scan should show an "Invalid subnet" error without scanning.
3. **Checksum** (so downloaders can verify the unsigned exe):
   ```powershell
   Get-FileHash dist\CyberTracker2026.exe -Algorithm SHA256
   ```
   Put the hash in a `CyberTracker2026.exe.sha256` text file, or paste
   it into the release notes (template below).
4. **Create the release** on GitHub: repo → **Releases** → **Draft a new
   release** → tag `v1.0.0` (create it on publish, target `main`) →
   title `CyberTracker v1.0.0` → paste the notes below → attach
   `CyberTracker2026.exe` (and the `.sha256` file if you made one) →
   **Publish release**.
5. **Screenshot** (while you have the GUI open): capture the main window
   with demo/made-up data only — no real host inventory, MAC addresses
   or hostnames — save as `docs/screenshot.png`, embed it in the README
   under the title, and close issue #4's screenshot item. Windows
   Snipping Tool (`Win+Shift+S`) is enough; keep it under ~500 KB.
6. **After publishing**: point the README quick start at
   `https://github.com/mwbreur/CyberTracker/releases/latest` (the link
   is already in the README) and confirm the download works from a
   clean browser session.

## Release notes (ready to paste for v1.0.0)

```markdown
## CyberTracker v1.0.0

Network host tracker with a desktop GUI: scans your local subnet, tracks
hosts by MAC address, and detects IP changes between runs.

### Download

- **Windows:** `CyberTracker2026.exe` below — no Python needed. The exe
  is unsigned, so Windows SmartScreen may warn on first run; verify the
  SHA-256 checksum below if you want to be sure the file is intact.
- **From source** (Windows/macOS/Linux): Python 3.10+ with Tkinter,
  standard library only — `python network_tracker.py`.

SHA-256 (`CyberTracker2026.exe`): `<paste hash from Get-FileHash>`

### What's new

- First versioned release: the version is shown in the GUI and via
  `--version`.
- Invalid subnet input now shows a clear error instead of silently
  scanning 192.168.1.0/24.
- New `--subnet` and `--cli` flags; the CLI sweep targets your local
  /24 by default.

Only scan networks you own or are authorised to assess. MIT licensed.
```

## Retiring the committed executables

Do **not** delete the three tracked `dist/*.exe` files until the v1.0.0
release asset is published and verified downloadable — until then they
are the only Windows download. Afterwards, removal is a deliberate
follow-up change (history keeps them; new clones get ~37 MB smaller).
If the `-test` / `double ports` builds have historical value, attach
them to the release as clearly labelled legacy assets first.

## Future releases

Bump `__version__` + `CHANGELOG.md`, rebuild, checksum, tag `vX.Y.Z`,
paste notes from the changelog entry. Keep the exe name stable
(`CyberTracker2026.exe`) so links and checksums stay predictable.
