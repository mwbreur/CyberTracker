# Contributing

Thanks for helping improve CyberTracker. Bug reports, documentation fixes
and small, focused pull requests are welcome.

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

Explain the problem and the expected behaviour, note how you verified the
change (OS, Python version, exe vs. source), and update the README when
user-visible behaviour changes. Do not commit new executables to `dist/` —
release builds belong in GitHub Releases.
