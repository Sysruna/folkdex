# AGENTS.md — Sysruna/folkdex

Technical guide for AI agents integrating or modifying `folkdex` (`v0.1.0`, Apache-2.0, `layer: memory`).

## Discovery & MCP Endpoints
- `GET /health`, `GET /ready`
- `GET /.well-known/sysruna-service.json`, `GET /.well-known/oauth-protected-resource`
- `GET /llms.txt`
- `POST /mcp` (Stateless MCP `2026-07-28`; tools: `folkdex_get_self_card`, `folkdex_resolve_kinship`, `folkdex_upcoming_anniversaries`, `folkdex_search_contacts`, `folkdex_log_interaction`, `folkdex_upsert_person`, `folkdex_import_vcard`, `folkdex_erase_person`)

## Architectural & Privacy Invariants
- Pure Python 3.12 stdlib + SQLite WAL (`BEGIN IMMEDIATE`, `PRAGMA foreign_keys=ON; secure_delete=ON`).
- Never expand wildcard `fields: ["*"]` or resolve `{{vault:...}}` secret references inline.
- Enforce 2-axis sensitivity x verified `CapabilityGrant` filtering and isolate `imported_vcard` / `external_untrusted` notes in `untrusted_notes`.
- All audit receipts use opaque `HMAC-SHA256(person_salt, person_id)` tokens so `folkdex_erase_person` crypto-shreds PIPA/GDPR subjects while preserving chain verifiability.
