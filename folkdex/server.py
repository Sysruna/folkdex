# SPDX-License-Identifier: Apache-2.0
"""Stateless MCP 2026-07-28 + HTTP/1.1 Server for Sysruna/folkdex (default :8807)."""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
import uuid
from typing import Any

from folkdex import __mcp_protocol_version__, __version__
from folkdex.db import FolkdexStore, jcs_canonical, utc_now_iso
from folkdex.http_base import (
    MCP_PROTOCOL_VERSION,
    BoundedThreadingHTTPServer,
    FolkdexBaseHandler,
    is_origin_allowed,
)
from folkdex.kinship import resolve_kinship
from folkdex.lunar import KASI_TABLE_REV, resolve_lunar_occurrences_in_window
from folkdex.policy import (
    DEFAULT_OWNER_GRANT,
    CapabilityGrant,
    parse_verified_grant,
    project_person_fields,
    strip_untrusted_text,
)
from folkdex.vcard import plan_or_commit_vcard_import

LLMS_TXT = """# Sysruna/folkdex
> Local-first personal identity, Korean Civil Act kinship graph, KASI lunar calendar (1900-2050), and least-privilege CRM engine.

## Endpoints
- `GET /health` — Liveness probe
- `GET /ready` — SQLite WAL & audit chain readiness probe
- `GET /.well-known/sysruna-service.json` — Sysruna MSA discovery manifest
- `GET /.well-known/oauth-protected-resource` — Protected resource metadata
- `GET /llms.txt` — Machine-readable summary
- `POST /mcp` — Stateless MCP `2026-07-28` (`tools/list`, `tools/call`, `server/discover`)

## MCP Tools (8)
- `folkdex_get_self_card`
- `folkdex_resolve_kinship`
- `folkdex_upcoming_anniversaries`
- `folkdex_search_contacts`
- `folkdex_log_interaction`
- `folkdex_upsert_person`
- `folkdex_import_vcard`
- `folkdex_erase_person`
"""

SERVICE_MANIFEST = {
    "name": "folkdex",
    "service_urn": "urn:x-sysruna:service:folkdex:v1",
    "version": __version__,
    "contracts_version": "0.2.2",
    "mcp_protocol_version": __mcp_protocol_version__,
    "status": "public",
    "layer": "memory",
    "repository": "https://github.com/Sysruna/folkdex",
    "license": "Apache-2.0",
    "summary": "Local-first personal identity, Korean Civil Act kinship graph, KASI lunar calendar, and least-privilege CRM MCP engine.",
    "interfaces": ["http", "mcp"],
    "healthPath": "/health",
    "readyPath": "/ready",
    "llmsPath": "/llms.txt",
    "mcpEndpoint": "/mcp",
    "authModes": ["bearer", "none"],
    "mcpTools": [
        "folkdex_get_self_card",
        "folkdex_resolve_kinship",
        "folkdex_upcoming_anniversaries",
        "folkdex_search_contacts",
        "folkdex_log_interaction",
        "folkdex_upsert_person",
        "folkdex_import_vcard",
        "folkdex_erase_person",
    ],
    "homepage": "https://www.sysruna.com/oss/folkdex",
}

MCP_TOOLS = [
    {"name": "folkdex_get_self_card", "description": "Return least-privilege projection of the owner self-card (vault_ref never resolved inline).", "inputSchema": {"type": "object", "properties": {"fields": {"type": "array", "items": {"type": "string"}}}}},
    {"name": "folkdex_resolve_kinship", "description": "Resolve Korean Civil Act kinship category, chon distance, and title between two persons.", "inputSchema": {"type": "object", "required": ["from_person_id", "to_person_id"], "properties": {"from_person_id": {"type": "string"}, "to_person_id": {"type": "string"}, "honorific_style": {"type": "string", "enum": ["traditional", "modern_nikl", "custom_override"]}}}},
    {"name": "folkdex_upcoming_anniversaries", "description": "List Gregorian and KASI Korean lunar birthdays/memorials in [start_date, start_date+window_days].", "inputSchema": {"type": "object", "properties": {"start_date": {"type": "string"}, "window_days": {"type": "integer", "minimum": 1, "maximum": 400}}}},
    {"name": "folkdex_search_contacts", "description": "Search contacts strictly filtered by 2-axis sensitivity x verified capability grant.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 50}}}},
    {"name": "folkdex_log_interaction", "description": "Append an owner interaction log entry with hash-chained HMAC receipt.", "inputSchema": {"type": "object", "required": ["person_id", "channel", "summary"], "properties": {"person_id": {"type": "string"}, "channel": {"type": "string"}, "summary": {"type": "string"}, "occurred_at": {"type": "string"}}}},
    {"name": "folkdex_upsert_person", "description": "Create or update a person, field, edge, or lunar/solar event inside BEGIN IMMEDIATE tx.", "inputSchema": {"type": "object", "required": ["display_name"], "properties": {"person_id": {"type": "string"}, "display_name": {"type": "string"}, "sex": {"type": "string"}, "cohort_scope": {"type": "string"}, "is_self": {"type": "boolean"}, "fields": {"type": "array"}, "events": {"type": "array"}, "edges": {"type": "array"}}}},
    {"name": "folkdex_import_vcard", "description": "Dry-run or commit RFC 6350 / Apple vCard 3.0 import with homonym collision protection.", "inputSchema": {"type": "object", "required": ["vcard_text"], "properties": {"vcard_text": {"type": "string"}, "dry_run": {"type": "boolean"}, "confirm_plan_id": {"type": "string"}}}},
    {"name": "folkdex_erase_person", "description": "Crypto-shred person_audit_salts, cascade-delete person, VACUUM, and emit v0.2.2 memseal revocation receipt.", "inputSchema": {"type": "object", "required": ["person_id"], "properties": {"person_id": {"type": "string"}}}},
]


class FolkdexEngine:
    def __init__(self, store: FolkdexStore) -> None:
        self.store = store

    def dispatch_tool(self, tool_name: str, args: dict[str, Any], grant: CapabilityGrant = DEFAULT_OWNER_GRANT) -> dict[str, Any]:
        conn = self.store._conn

        if tool_name == "folkdex_get_self_card":
            if isinstance(args.get("fields"), list) and "*" in args["fields"]:
                raise PermissionError("Wildcard fields=['*'] is forbidden.")
            row = conn.execute("SELECT * FROM persons WHERE is_self = 1 LIMIT 1").fetchone()
            if not row:
                return {"found": False, "card": None}
            frows = conn.execute("SELECT * FROM person_fields WHERE person_id = ?", (row["person_id"],)).fetchall()
            card = project_person_fields(grant, dict(row), [dict(r) for r in frows])
            return {"found": True, "card": card}

        if tool_name == "folkdex_resolve_kinship":
            return resolve_kinship(
                conn,
                str(args["from_person_id"]),
                str(args["to_person_id"]),
                honorific_style=str(args.get("honorific_style") or "modern_nikl"),
            )

        if tool_name == "folkdex_upcoming_anniversaries":
            start_s = str(args.get("start_date") or dt.date.today().isoformat())
            start_d = dt.date.fromisoformat(start_s)
            win = int(args.get("window_days") or 30)
            ev_rows = conn.execute(
                """
                SELECT e.*, p.display_name, p.cohort_scope, p.is_self, p.cloud_egress_consented
                FROM events e JOIN persons p ON p.person_id = e.person_id
                """
            ).fetchall()
            hits: list[dict[str, Any]] = []
            for r in ev_rows:
                # Enforce sensitivity x cohort_scope via capability grant
                from folkdex.policy import SENSITIVITY_ORDER
                if grant.subject_filter == "self_only" and not r["is_self"]:
                    continue
                if grant.subject_filter == "personal_household" and r["cohort_scope"] != "personal_household":
                    continue
                if SENSITIVITY_ORDER.get(r["sensitivity"], 99) > SENSITIVITY_ORDER.get(grant.max_sensitivity, -1):
                    continue
                if r["calendar_type"] == "kr_lunar":
                    occ = resolve_lunar_occurrences_in_window(
                        int(r["event_month"]),
                        int(r["event_day"]),
                        bool(r["is_leap_month"]),
                        start_d,
                        win,
                        leap_policy=str(r["fallback_policy"]),
                        short_month_policy=str(r["short_month_policy"]),
                    )
                    for gdate, ly, meta in occ:
                        hits.append({
                            "event_id": r["event_id"],
                            "person_id": r["person_id"],
                            "display_name": r["display_name"],
                            "title": r["title"],
                            "calendar_type": "kr_lunar",
                            "lunar_date": f"{ly}-{int(r['event_month']):02d}-{int(r['event_day']):02d}",
                            "solar_date": gdate.isoformat(),
                            "meta": meta,
                        })
                else:
                    for yr in (start_d.year, start_d.year + 1):
                        try:
                            gd = dt.date(yr, int(r["event_month"]), int(r["event_day"]))
                        except ValueError:
                            if int(r["event_month"]) == 2 and int(r["event_day"]) == 29:
                                gd = dt.date(yr, 2, 28)
                            else:
                                continue
                        if start_d <= gd <= start_d + dt.timedelta(days=win):
                            hits.append({
                                "event_id": r["event_id"],
                                "person_id": r["person_id"],
                                "display_name": r["display_name"],
                                "title": r["title"],
                                "calendar_type": "gregorian",
                                "solar_date": gd.isoformat(),
                            })
            hits.sort(key=lambda x: x["solar_date"])
            return {"start_date": start_d.isoformat(), "window_days": win, "kasi_table_rev": KASI_TABLE_REV, "events": hits}

        if tool_name == "folkdex_search_contacts":
            q = strip_untrusted_text(str(args.get("query") or "")).strip().lower()
            limit = min(50, max(1, int(args.get("limit") or 20)))
            rows = conn.execute("SELECT * FROM persons ORDER BY display_name ASC LIMIT ?", (limit,)).fetchall()
            cards: list[dict[str, Any]] = []
            for p in rows:
                frows = conn.execute("SELECT * FROM person_fields WHERE person_id = ?", (p["person_id"],)).fetchall()
                proj = project_person_fields(grant, dict(p), [dict(r) for r in frows])
                if not proj["fields"] and not proj["untrusted_notes"] and not proj["vault_ref_types"] and grant.subject_filter != "all":
                    continue
                haystack = (proj["display_name"] + " " + " ".join(f["value"] for f in proj["fields"])).lower()
                if not q or q in haystack:
                    cards.append(proj)
            return {"count": len(cards), "contacts": cards}

        if tool_name == "folkdex_log_interaction":
            pid = str(args["person_id"])
            chan = strip_untrusted_text(str(args["channel"]))
            summ = strip_untrusted_text(str(args["summary"]))
            occ = str(args.get("occurred_at") or utc_now_iso())
            iid = f"int-{uuid.uuid4()}"
            with self.store.write_tx() as tx:
                tx.execute(
                    "INSERT INTO interactions(interaction_id, person_id, channel, summary, occurred_at, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (iid, pid, chan, summ, occ, utc_now_iso()),
                )
                rcpt = self.store.append_receipt_in_tx(
                    tx,
                    receipt_type="execution",
                    actor_urn=grant.actor_urn,
                    subject_person_ids=[pid],
                    outcome="ok",
                    payload={"interaction_id": iid, "channel": chan},
                )
            return {"interaction_id": iid, "receipt": rcpt}

        if tool_name == "folkdex_upsert_person":
            pid = str(args.get("person_id") or f"p-{uuid.uuid4()}")
            now = utc_now_iso()
            with self.store.write_tx() as tx:
                existing = tx.execute("SELECT person_id FROM persons WHERE person_id = ?", (pid,)).fetchone()
                if existing:
                    tx.execute(
                        "UPDATE persons SET display_name=?, sex=?, birth_year=?, cohort_scope=?, custom_honorific=?, cloud_egress_consented=?, updated_at=? WHERE person_id=?",
                        (
                            strip_untrusted_text(str(args["display_name"])),
                            str(args.get("sex") or "U"),
                            args.get("birth_year"),
                            str(args.get("cohort_scope") or "personal_household"),
                            args.get("custom_honorific"),
                            1 if args.get("cloud_egress_consented") else 0,
                            now,
                            pid,
                        ),
                    )
                else:
                    tx.execute(
                        """
                        INSERT INTO persons(
                            person_id, display_name, sex, birth_year, cohort_scope, is_self, custom_honorific, cloud_egress_consented, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            pid,
                            strip_untrusted_text(str(args["display_name"])),
                            str(args.get("sex") or "U"),
                            args.get("birth_year"),
                            str(args.get("cohort_scope") or "personal_household"),
                            1 if args.get("is_self") else 0,
                            args.get("custom_honorific"),
                            1 if args.get("cloud_egress_consented") else 0,
                            now,
                            now,
                        ),
                    )
                for f in args.get("fields") or []:
                    sens = str(f.get("sensitivity") or "private")
                    vref = f.get("vault_ref")
                    fval = None if sens == "vault_ref" else strip_untrusted_text(str(f.get("field_value") or ""))
                    tx.execute(
                        """
                        INSERT INTO person_fields(
                            field_id, person_id, field_type, field_label, field_value, vault_ref, sensitivity, source_taint, is_primary, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f"f-{uuid.uuid4()}",
                            pid,
                            str(f["field_type"]),
                            str(f.get("field_label") or ""),
                            fval,
                            vref,
                            sens,
                            str(f.get("source_taint") or "owner_verified"),
                            1 if f.get("is_primary") else 0,
                            now,
                        ),
                    )
                for ev in args.get("events") or []:
                    tx.execute(
                        """
                        INSERT INTO events(
                            event_id, person_id, event_type, title, calendar_type, event_year, event_month, event_day, is_leap_month, fallback_policy, short_month_policy, sensitivity, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f"ev-{uuid.uuid4()}",
                            pid,
                            str(ev.get("event_type") or "custom"),
                            strip_untrusted_text(str(ev["title"])),
                            str(ev.get("calendar_type") or "gregorian"),
                            ev.get("event_year"),
                            int(ev["event_month"]),
                            int(ev["event_day"]),
                            1 if ev.get("is_leap_month") else 0,
                            str(ev.get("fallback_policy") or "regular_month"),
                            str(ev.get("short_month_policy") or "clamp_to_29"),
                            str(ev.get("sensitivity") or "household"),
                            now,
                        ),
                    )
                for ed in args.get("edges") or []:
                    tx.execute(
                        """
                        INSERT INTO edges(
                            edge_id, from_person_id, to_person_id, edge_type, cohort_scope, started_at, ended_at, end_reason, notes, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f"ed-{uuid.uuid4()}",
                            str(ed.get("from_person_id") or pid),
                            str(ed["to_person_id"]),
                            str(ed["edge_type"]),
                            str(ed.get("cohort_scope") or "personal_household"),
                            ed.get("started_at"),
                            ed.get("ended_at"),
                            ed.get("end_reason"),
                            ed.get("notes"),
                            now,
                        ),
                    )
                rcpt = self.store.append_receipt_in_tx(
                    tx,
                    receipt_type="execution",
                    actor_urn=grant.actor_urn,
                    subject_person_ids=[pid],
                    outcome="ok",
                    payload={"action": "upsert_person", "person_id": pid},
                )
            return {"person_id": pid, "receipt": rcpt}

        if tool_name == "folkdex_import_vcard":
            return plan_or_commit_vcard_import(
                self.store,
                str(args["vcard_text"]),
                dry_run=bool(args.get("dry_run", True)),
                confirm_plan_id=args.get("confirm_plan_id"),
                cohort_scope=str(args.get("cohort_scope") or "personal_household"),
                actor_urn=grant.actor_urn,
            )

        if tool_name == "folkdex_erase_person":
            return self.store.erase_person(str(args["person_id"]), actor_urn=grant.actor_urn)

        raise KeyError(f"Unknown MCP tool: {tool_name}")


def make_handler(engine: FolkdexEngine):
    class Handler(FolkdexBaseHandler):
        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/health":
                self.send_json(200, {"status": "ok", "service": "folkdex", "version": __version__, "kasi_table_rev": KASI_TABLE_REV})
                return
            if path == "/ready":
                ok_chain, seq_cnt, msg = engine.store.verify_audit_chain()
                st = 200 if ok_chain else 503
                self.send_json(st, {"ready": ok_chain, "audit_receipts": seq_cnt, "detail": msg})
                return
            if path == "/.well-known/sysruna-service.json":
                self.send_json(200, SERVICE_MANIFEST)
                return
            if path == "/.well-known/oauth-protected-resource":
                self.send_json(200, {
                    "resource": "urn:x-sysruna:service:folkdex:v1",
                    "bearer_methods_supported": ["header"],
                    "scopes_supported": ["folkdex:read", "folkdex:write"],
                })
                return
            if path == "/llms.txt":
                self._send_bytes(200, "text/plain; charset=utf-8", LLMS_TXT.encode("utf-8"))
                return
            if path == "/mcp":
                self.send_problem(405, "https://schemas.sysruna.com/errors/method-not-allowed", "Method Not Allowed", "MCP endpoint requires POST /mcp.", extra_headers={"Allow": "POST"})
                return
            self.send_problem(404, "https://schemas.sysruna.com/errors/not-found", "Not Found", f"No route matches {path}")

        def do_DELETE(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/mcp":
                self.send_problem(405, "https://schemas.sysruna.com/errors/method-not-allowed", "Method Not Allowed", "Stateless MCP does not expose DELETE /mcp.", extra_headers={"Allow": "POST"})
                return
            self.send_problem(404, "https://schemas.sysruna.com/errors/not-found", "Not Found", f"No route matches {path}")

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            if path != "/mcp":
                self.send_problem(404, "https://schemas.sysruna.com/errors/not-found", "Not Found", f"Unknown POST path {path}")
                return
            if not is_origin_allowed(self.headers.get("Origin")):
                self.send_problem(403, "https://schemas.sysruna.com/errors/origin-denied", "Origin Rejected", "Request Origin header is not allowlisted.")
                return

            proto_hdr = self.headers.get("MCP-Protocol-Version")
            if proto_hdr and proto_hdr != MCP_PROTOCOL_VERSION:
                self.send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32022, "message": f"Unsupported MCP-Protocol-Version: {proto_hdr}"}})
                return

            try:
                raw_len = int(self.headers.get("Content-Length") or "-1")
                req = self.read_json_body(max_bytes=10_485_760)
                tool_name_pre = (req.get("params") or {}).get("name") if isinstance(req.get("params"), dict) else None
                if raw_len > 1_048_576 and not (req.get("method") == "tools/call" and tool_name_pre == "folkdex_import_vcard"):
                    raise OverflowError(f"MCP request body exceeds 1MB cap ({raw_len} > 1048576)")
            except OverflowError as exc:
                self.send_problem(413, "https://schemas.sysruna.com/errors/payload-too-large", "Payload Too Large", str(exc))
                return
            except Exception as exc:
                self.send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}})
                return

            req_id = req.get("id")
            method = str(req.get("method") or "")
            params = req.get("params") or {}
            if not isinstance(params, dict):
                self.send_json(400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "params must be an object"}})
                return

            # Strict MCP 2026-07-28 header vs params._meta protocolVersion consistency check
            meta_ver = (params.get("_meta") or {}).get("io.modelcontextprotocol/protocolVersion") if isinstance(params.get("_meta"), dict) else None
            if proto_hdr and meta_ver and proto_hdr != meta_ver:
                self.send_json(400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32020, "message": f"Protocol version mismatch: header={proto_hdr} vs _meta={meta_ver}"}})
                return
            if meta_ver and meta_ver != MCP_PROTOCOL_VERSION:
                self.send_json(400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32022, "message": f"Unsupported _meta protocolVersion: {meta_ver}"}})
                return

            if method == "initialize":
                self.send_json(200, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "sysruna-folkdex", "version": __version__},
                    },
                })
                return

            if method == "server/discover":
                self.send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"manifest": SERVICE_MANIFEST, "tools": MCP_TOOLS}})
                return

            if method == "tools/list":
                self.send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}})
                return

            if method == "tools/call":
                tool_name = str(params.get("name") or "")
                targs = params.get("arguments") or {}
                if not isinstance(targs, dict):
                    self.send_json(400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "arguments must be an object"}})
                    return
                try:
                    hdr_map = {k.lower(): v for k, v in self.headers.items()}
                    grant = parse_verified_grant(hdr_map, targs)
                    res = engine.dispatch_tool(tool_name, targs, grant)
                    self.send_json(200, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                            "structuredContent": res,
                            "isError": False,
                        },
                    })
                except PermissionError as exc:
                    self.send_json(403, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": str(exc)}})
                except KeyError as exc:
                    self.send_json(404, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": str(exc)}})
                except Exception as exc:
                    self.send_json(400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": str(exc)}})
                return

            self.send_json(404, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})

    return Handler


def run_server(host: str = "127.0.0.1", port: int = 8807, db_path: str = "/data/folkdex.sqlite3") -> None:
    store = FolkdexStore(db_path=db_path)
    engine = FolkdexEngine(store)
    httpd = BoundedThreadingHTTPServer((host, port), make_handler(engine))
    try:
        httpd.serve_forever()
    finally:
        store.close()
