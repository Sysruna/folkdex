<p align="center"><img src="assets/banner.svg" alt="Sysruna folkdex banner" width="100%"></p>

# Sysruna / folkdex

**Local-First Personal Identity, Korean Statutory Kinship Graph, KASI Lunar Calendar, Unified Address Book & Least-Privilege Personal CRM Engine** over **Stateless MCP `2026-07-28`** (`:8807`).

> **Non-Affiliation Notice:** `Sysruna/folkdex` is an independent open-source project under Apache-2.0 and is not affiliated with commercial products Folk (`folk.app`) or Dex (`getdex.com`).

[한국어 README (README.ko.md)](README.ko.md) · [Agent Spec (`llms.txt`)](llms.txt) · [Service Manifest](manifest/sysruna-service.json) · [Showcase](https://www.sysruna.com/oss/folkdex)

## Key Capabilities
- **Pure Python 3.12 Stdlib + Hardened SQLite WAL**: `BEGIN IMMEDIATE` write transactions, `PRAGMA foreign_keys=ON`, `secure_delete=ON`, and optional `sqlcipher3` driver hook (`pip install sysruna-folkdex[sqlcipher]`).
- **2-Axis Least-Privilege Projection & Vault Boundary**: Orthogonal `(sensitivity x server-verified CapabilityGrant)` filtering; forbids wildcard `fields: ["*"]`, never expands `{{vault:...}}` inline, isolates untrusted vCard text in `untrusted_notes` after stripping Unicode TAG (`U+E0000..U+E007F`) & Bidi overrides.
- **Crypto-Shredded RFC 8785 HMAC Audit Chain**: Records opaque `HMAC-SHA256(person_salt, person_id)` tokens so `folkdex_erase_person` fulfills PIPA/GDPR erasure (`VACUUM` + `v0.2.2` `memseal` revocation receipt) without breaking hash-chain verification.
- **Korean Civil Act (Arts. 767–777) 5-State FSM + 0-1 BFS**: Computes legal blood (`<=8`촌), legal in-law (`<=4`촌), spouse (`0`촌), divorce termination vs. bereavement+remarriage (Art. 775), adoption symmetry (Art. 772), and distinguishes customary **사돈 (`SADON_CUSTOMARY`)** from statutory affinity.
- **Embedded 321B KASI Lunar Engine (1900–2050 KST)**: Official Korean Astronomy & Space Science Institute dates (verified `2027-02-07` & `2028-01-27` Seollal) with 3-lunar-year window scanning.

## Quick Start
```bash
git clone https://github.com/Sysruna/folkdex.git && cd folkdex
python3 -m unittest discover -s tests -v
python3 -m folkdex.cli serve --host 127.0.0.1 --port 8807 --db ./folkdex.sqlite3
```
