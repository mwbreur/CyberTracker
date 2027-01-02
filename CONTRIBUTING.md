# Contributing

Thanks for helping improve CyberTracker. Bug reports, documentation fixes
and small, focused pull requests are welcome. Questions are welcome as
issues too — say in the title that it is a question if you are not sure
something is a bug. For security problems, see [SECURITY.md](SECURITY.md)
instead of opening a public issue. Everyone taking part is expected to
follow the [Code of Conduct](CODE_OF_CONDUCT.md). This is a hobby project
maintained in spare time, so review and replies are best-effort and may
take a while.

## Ground rules

- Only scan networks you own or are authorised to assess.
- Never include real network inventories, host lists, MAC addresses or
  logs from a real network in issues, pull requests or fixtures. Use
  made-up addresses (e.g. `192.168.1.50`, `AA:BB:CC:DD:EE:FF`) in examples.
- Keep changes scoped; avoid unrelated reformatting.

## Running from source

Python 3.10+ with Tkinter; the app uses only the standard library.

```bash
python network_tracker.py
```

## Checks before submitting

```bash
python -m unittest discover -s tests -v
python -m compileall -q network_tracker.py tests
```

Add or update a test in `tests/` when you change scanning, subnet or
persistence logic.

## Pull requests

Work on a branch off `main` (for example `fix/subnet-parsing`) and open a
pull request against `main`; do not push directly to `main`. Explain the
problem and the expected behaviour, note how you verified the change (OS,
Python version, exe vs. source), update the README when user-visible
behaviour changes, and add a `CHANGELOG.md` entry under **Unreleased**.
Do not commit new executables to `dist/` — release builds belong in
GitHub Releases.
