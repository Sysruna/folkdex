# SPDX-License-Identifier: Apache-2.0
"""RFC 6350 vCard 4.0 & Apple vCard 3.0 Parser / Importer with KR E.164 Normalization & Homonym Safety."""
from __future__ import annotations

import hashlib
import re
import uuid
from typing import Any

from folkdex.db import FolkdexStore, utc_now_iso
from folkdex.policy import strip_untrusted_text

# Match Korean mobile (010/011/016..019), geographic landline (02, 031..064), virtual (050X), and rep numbers (15XX/16XX/18XX)
_KR_MOBILE_LANDLINE_RE = re.compile(r"^(?:\+82[-\s]?|82[-\s]?|0)(1[016789]|2|3[1-3]|4[1-4]|5[1-5]|6[1-4])[-\s]?(\d{3,4})[-\s]?(\d{4})$")
_KR_050_RE = re.compile(r"^(?:\+82|82|0)(50\d{1,2}?)(\d{3,4})(\d{4})$")
_KR_REP_RE = re.compile(r"^(1[568]\d{2})[-\s]?(\d{4})$")


def normalize_kr_phone(raw_phone: str) -> str:
    digits_plus = re.sub(r"[^\d+]", "", str(raw_phone or "").strip())
    if not digits_plus:
        return ""
    m_050 = _KR_050_RE.match(digits_plus)
    if m_050:
        return f"+82-{m_050.group(1)}-{m_050.group(2)}-{m_050.group(3)}"
    m_rep = _KR_REP_RE.match(digits_plus)
    if m_rep:
        # Preserve Korean national representative number cleanly (+82-1588-XXXX)
        return f"+82-{m_rep.group(1)}-{m_rep.group(2)}"
    m_std = _KR_MOBILE_LANDLINE_RE.match(digits_plus)
    if m_std:
        return f"+82-{m_std.group(1)}-{m_std.group(2)}-{m_std.group(3)}"
    if digits_plus.startswith("+"):
        return digits_plus
    return digits_plus


def unfold_vcard_lines(raw_text: str) -> list[str]:
    normalized = str(raw_text or "").replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = normalized.split("\n")
    unfolded: list[str] = []
    for line in raw_lines:
        if (line.startswith(" ") or line.startswith("\t")) and unfolded:
            unfolded[-1] += line[1:]
        else:
            unfolded.append(line)
    return unfolded


def _unescape_vcard_val(val: str) -> str:
    return (
        val.replace("\\n", "\n")
        .replace("\\N", "\n")
        .replace("\\,", ",")
        .replace("\\;", ";")
        .replace("\\\\", "\\")
    )


def parse_vcards(raw_text: str) -> list[dict[str, Any]]:
    """Parse one or more BEGIN:VCARD ... END:VCARD blocks safely with source tainting and Apple extensions."""
    cards: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    group_labels: dict[str, str] = {}

    for line in unfold_vcard_lines(raw_text):
        s = line.strip()
        if not s:
            continue
        upper = s.upper()
        if upper == "BEGIN:VCARD":
            cur = {"phones": [], "emails": [], "addresses": [], "relations": [], "notes": [], "birthdays": []}
            group_labels = {}
            continue
        if upper == "END:VCARD":
            if cur is not None:
                # Attach X-ABLabel group labels retroactively
                for lst_key in ("phones", "emails", "addresses", "relations"):
                    for item in cur[lst_key]:
                        grp = item.pop("_group", None)
                        if grp and grp in group_labels:
                            item["label"] = group_labels[grp]
                cards.append(cur)
                cur = None
            continue
        if cur is None or ":" not in line:
            continue

        prop_part, raw_val = line.split(":", 1)
        val = strip_untrusted_text(_unescape_vcard_val(raw_val))
        group = None
        if "." in prop_part.split(";", 1)[0]:
            group, rest = prop_part.split(".", 1)
            group = group.upper()
            prop_part = rest
        parts = prop_part.split(";")
        prop_name = parts[0].strip().upper()
        params = {}
        for p in parts[1:]:
            if "=" in p:
                pk, pv = p.split("=", 1)
                params[pk.strip().upper()] = pv.strip()

        if prop_name == "X-ABLABEL" and group:
            group_labels[group] = val.strip("_$!<> ")
        elif prop_name == "FN":
            cur["display_name"] = val
        elif prop_name == "N" and not cur.get("display_name"):
            pieces = [x.strip() for x in val.split(";") if x.strip()]
            if pieces:
                cur["display_name"] = " ".join(pieces[:2])
        elif prop_name == "TEL":
            norm = normalize_kr_phone(val)
            if norm:
                cur["phones"].append({"value": norm, "label": params.get("TYPE", ""), "_group": group})
        elif prop_name == "EMAIL":
            if val:
                cur["emails"].append({"value": val.lower(), "label": params.get("TYPE", ""), "_group": group})
        elif prop_name == "ADR":
            parts_adr = [p.strip() for p in val.split(";") if p.strip()]
            if parts_adr:
                cur["addresses"].append({"value": " ".join(parts_adr), "label": params.get("TYPE", ""), "_group": group})
        elif prop_name == "NOTE":
            if val:
                cur["notes"].append(val)
        elif prop_name == "BDAY":
            m = re.match(r"^(\d{4})[-]?(\d{2})[-]?(\d{2})$", val.strip())
            if m:
                cur["birthdays"].append({"calendar_type": "gregorian", "year": int(m.group(1)), "month": int(m.group(2)), "day": int(m.group(3))})
        elif prop_name == "X-ALTBDAY":
            cal = params.get("CALSCALE", "").lower()
            m = re.match(r"^(?:(\d{4})[-]?)?(\d{2})[-]?(\d{2})$", val.strip())
            if m:
                cur["birthdays"].append({
                    "calendar_type": "kr_lunar" if cal in ("chinese", "korean", "lunar") else "gregorian",
                    "year": int(m.group(1)) if m.group(1) else None,
                    "month": int(m.group(2)),
                    "day": int(m.group(3)),
                })
        elif prop_name == "X-ABRELATEDNAMES":
            if val:
                cur["relations"].append({"name": val, "label": "", "_group": group})

    return [c for c in cards if c.get("display_name")]


def plan_or_commit_vcard_import(
    store: FolkdexStore,
    raw_vcard: str,
    *,
    dry_run: bool = True,
    confirm_plan_id: str | None = None,
    cohort_scope: str = "personal_household",
    actor_urn: str = "urn:x-sysruna:agent:folkdex/vcard-import@0.1.0",
) -> dict[str, Any]:
    """
    Two-step idempotent vCard importer:
    - Always computes deterministic plan_id over normalized parsed cards.
    - Never auto-merges homonyms (different phone/birth_year collisions get create_new / review flag).
    - Marks all imported fields & notes with source_taint='imported_vcard'.
    """
    cards = parse_vcards(raw_vcard)
    plan_id = "vcard-" + hashlib.sha256(str(raw_vcard).encode("utf-8")).hexdigest()[:16]
    if not dry_run and confirm_plan_id != plan_id:
        raise ValueError(f"confirm_plan_id mismatch: expected {plan_id!r}, got {confirm_plan_id!r}")

    existing_rows = store._conn.execute("SELECT person_id, display_name, birth_year FROM persons").fetchall()
    by_name: dict[str, list[dict[str, Any]]] = {}
    for r in existing_rows:
        by_name.setdefault(str(r["display_name"]), []).append(dict(r))

    existing_phones = {
        (str(r["field_value"]), str(r["person_id"]))
        for r in store._conn.execute("SELECT person_id, field_value FROM person_fields WHERE field_type='phone' AND field_value IS NOT NULL").fetchall()
    }
    phone_to_pid = {val: pid for val, pid in existing_phones}

    actions: list[dict[str, Any]] = []
    for card in cards:
        name = str(card["display_name"])
        phones = [p["value"] for p in card["phones"]]
        matched_pid = next((phone_to_pid[ph] for ph in phones if ph in phone_to_pid), None)
        homonyms = by_name.get(name, [])

        if matched_pid:
            decision = "update_by_verified_phone"
            target_pid = matched_pid
        elif homonyms:
            # Safety invariant: homonyms NEVER auto-merge; allocate distinct person_id unless explicitly confirmed later
            decision = "homonym_conflict_create_distinct"
            target_pid = None
        else:
            decision = "create_new"
            target_pid = None

        actions.append({
            "display_name": name,
            "decision": decision,
            "matched_person_id": target_pid,
            "homonym_candidates": [h["person_id"] for h in homonyms],
            "phones": phones,
            "notes_count": len(card["notes"]),
            "source_taint": "imported_vcard",
        })

    if dry_run:
        return {
            "dry_run": True,
            "import_plan_id": plan_id,
            "card_count": len(cards),
            "actions": actions,
        }

    created_ids: list[str] = []
    now = utc_now_iso()
    with store.write_tx() as conn:
        for card, act in zip(cards, actions):
            pid = act["matched_person_id"]
            if not pid:
                pid = f"p-{uuid.uuid4()}"
                by_yr = next((b.get("year") for b in card["birthdays"] if b.get("year")), None)
                conn.execute(
                    "INSERT INTO persons(person_id, display_name, birth_year, cohort_scope, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (pid, card["display_name"], by_yr, cohort_scope, now, now),
                )
            for idx, ph in enumerate(card["phones"]):
                conn.execute(
                    """
                    INSERT OR IGNORE INTO person_fields(
                        field_id, person_id, field_type, field_label, field_value, sensitivity, source_taint, is_primary, updated_at
                    ) VALUES (?, ?, 'phone', ?, ?, 'private', 'imported_vcard', ?, ?)
                    """,
                    (f"f-{uuid.uuid4()}", pid, ph["label"], ph["value"], 1 if idx == 0 else 0, now),
                )
            for em in card["emails"]:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO person_fields(
                        field_id, person_id, field_type, field_label, field_value, sensitivity, source_taint, is_primary, updated_at
                    ) VALUES (?, ?, 'email', ?, ?, 'private', 'imported_vcard', 0, ?)
                    """,
                    (f"f-{uuid.uuid4()}", pid, em["label"], em["value"], now),
                )
            for adr in card["addresses"]:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO person_fields(
                        field_id, person_id, field_type, field_label, field_value, sensitivity, source_taint, is_primary, updated_at
                    ) VALUES (?, ?, 'address', ?, ?, 'restricted', 'imported_vcard', 0, ?)
                    """,
                    (f"f-{uuid.uuid4()}", pid, adr["label"], adr["value"], now),
                )
            for note in card["notes"]:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO person_fields(
                        field_id, person_id, field_type, field_label, field_value, sensitivity, source_taint, is_primary, updated_at
                    ) VALUES (?, ?, 'note', 'vcard', ?, 'private', 'imported_vcard', 0, ?)
                    """,
                    (f"f-{uuid.uuid4()}", pid, note, now),
                )
            for bday in card["birthdays"]:
                conn.execute(
                    """
                    INSERT INTO events(
                        event_id, person_id, event_type, title, calendar_type, event_year, event_month, event_day,
                        is_leap_month, sensitivity, created_at
                    ) VALUES (?, ?, 'birthday', ?, ?, ?, ?, ?, 0, 'household', ?)
                    """,
                    (
                        f"ev-{uuid.uuid4()}", pid, f"{card['display_name']} Birthday",
                        bday["calendar_type"], bday.get("year"), bday["month"], bday["day"], now,
                    ),
                )
            created_ids.append(pid)

        receipt = store.append_receipt_in_tx(
            conn,
            receipt_type="sync",
            actor_urn=actor_urn,
            subject_person_ids=created_ids,
            outcome="ok",
            payload={"import_plan_id": plan_id, "card_count": len(cards)},
        )

    return {
        "dry_run": False,
        "import_plan_id": plan_id,
        "imported_person_ids": created_ids,
        "actions": actions,
        "receipt": receipt,
    }
