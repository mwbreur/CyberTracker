# Changelog

All notable changes to CyberTracker are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project uses [Semantic Versioning](https://semver.org/). The version in
`network_tracker.py` (`__version__`) is the single source of truth; it is
shown in the GUI title and by `--version`.

## [Unreleased]

### Added

- `SECURITY.md` private reporting policy (#8) and Dependabot coverage for
  workflow actions (the app itself is standard-library only).
- PayPal donation link in the README Support section (#7).
- `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1) and an issue-template
  config linking private security reporting; CONTRIBUTING now describes
  the branch/PR flow, where to ask questions, and the spare-time review
  pace.

## [1.0.0] - 2027-01-01

First versioned release (prepared 2027-01-01; publishing the GitHub
Release asset is tracked in issue #4). The app previously shipped as unversioned
committed executables in `dist/`; from here, builds are published as
GitHub Releases assets (see `docs/RELEASING.md`).

### Added

- App version (`1.0.0`), shown in the GUI title/header and via
  `python network_tracker.py --version`.
- CLI flags: `--subnet CIDR` (prefills the GUI / sets the CLI sweep
  target) and `--cli` (force a CLI sweep instead of the GUI).
- This changelog and `docs/RELEASING.md` with the release checklist and
  ready-to-paste release notes.

### Fixed

- Invalid subnet input is now rejected with a clear error instead of
  silently scanning `192.168.1.0/24`. A typo in the Target Subnet field
  (or `--subnet`) shows the expected format and does not start a scan.
  Valid shorthand still works: `192.168.1` and `192.168.1.42` normalize
  to `192.168.1.0/24`, and the GUI shows the normalized value.
- Scanning a subnet larger than a /24 no longer materializes the whole
  host list before capping the sweep at 254 hosts; the GUI log notes
  when only the first hosts are swept.

### Changed

- The CLI fallback sweep now targets your detected local /24 instead of
  always assuming `192.168.1.0/24`.

[Unreleased]: https://github.com/mwbreur/CyberTracker/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/mwbreur/CyberTracker/releases/tag/v1.0.0
