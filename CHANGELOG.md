# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- The analyst job can read the tripwire alert log when it runs as your own uid. The log is now readable by the lab group; the token database stays private.

## [0.1.0] - 2026-12-17

### Added

- Docker Compose lab on an internal network: victim, Zeek (in the victim's network namespace), sinkhole, CoreDNS fake upstream, static fake C2, intranet web server, tripwire listener and an on-demand analyst job.
- Seeded traffic generator (`labkit`) with a jittered HTTP beacon, Poisson browsing noise, ad lookups, a DGA burst, and snooping on a decoy URL shortcut and decoy AWS keys.
- Report builder that combines beaconhunter, sinkhole, tripwire and attack-bingo into `reports/lab-report.{md,html,json}`.
- Sigma rules for beaconing, DGA-shaped names, NXDOMAIN bursts and honeytoken access, with committed attack-bingo coverage output.
- `Makefile` and `lab.ps1` runners (up, down, report, check, logs, status, clean, test, lint).
- CI: an end-to-end lab workflow gated by `tests/check_lab.py`, plus lint (yamllint, compose config, hadolint, shellcheck, ruff, mypy, unit tests, attack-bingo).
- Hardening: pinned images, non-root users, dropped capabilities, read-only root filesystems, `no-new-privileges`.

[0.1.0]: https://github.com/elsyian/detection-lab/releases/tag/v0.1.0
