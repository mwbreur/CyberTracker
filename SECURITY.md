# Security Policy

CyberTracker is a local network inventory and diagnostic tool. It performs
host discovery, port and service probing, banner collection, and UPnP/SSDP
discovery. These capabilities can generate traffic on the networks you
select.

## Supported versions

Please report security issues against the latest published release or the
latest commit on the default branch. Older experimental executables in
`dist/` are unsupported; use the current `CyberTracker2026.exe` release
or build from source when reproducing an issue.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through
[GitHub Private Vulnerability Reporting](https://github.com/mwbreur/CyberTracker/security/advisories/new).

Do not publish exploit details, sensitive host data, or proof-of-concept
payloads in public issues. If private reporting is unavailable, open an
issue containing only a request for a private reporting channel.

Include the affected version or commit, operating system, exact command-line
options or relevant GUI settings, steps to reproduce, expected and actual
behaviour, and security impact. Redact IP addresses, MAC addresses, hostnames,
banners, logs, and any other details that identify private networks or
devices.

## Scope and safe testing

- Scan only networks and devices you own or are explicitly authorised to
  assess.
- Do not test against other people's installations or networks.
- Do not include real network inventories, credentials, tokens, or private
  host information in reports.
- Avoid disruptive scan rates or probing on production networks when a
  local test environment can reproduce the issue.
- Report unexpected data exposure, unsafe command execution, insecure
  file handling, and vulnerabilities in packaged builds.

## Response

This is a hobby project maintained on a best-effort basis. There is no
bug-bounty programme or guaranteed response time. I will acknowledge valid
reports when practical and coordinate disclosure after a fix or mitigation
is available.
