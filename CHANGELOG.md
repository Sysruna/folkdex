# Changelog

All notable changes to **`Sysruna/folkdex`** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

## [0.1.0] - 2026-12-30
### Added
- Pure Python 3.12 stdlib + hardened SQLite WAL (BEGIN IMMEDIATE, secure_delete=ON) with optional sqlcipher driver hook
- 2-axis (sensitivity x CapabilityGrant) least-privilege projection, wildcard ban, {{vault:...}} isolation & knokup HITL egress
- Crypto-shredded RFC 8785 HMAC audit chain + PIPA/GDPR erasure (VACUUM + v0.2.2 memseal revocation receipt)
- Korean Civil Act 5-state FSM + 0-1 BFS kinship (사돈 vs 인척, Art. 775/772) + embedded 321B KASI lunar table (1900-2050)
- Byte-pinned `v0.2.2` shared contracts (`schemas/contracts/contracts.lock.json`) and CI conformance checks.
- Machine-readable AI discovery files (`AGENTS.md`, `llms.txt`, `llms-full.txt`, `CITATION.cff`, and `README.ko.md`).
- Automated supply-chain hardening (`.github/dependabot.yml` and pinned OpenSSF Scorecard workflow).
