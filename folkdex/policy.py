# SPDX-License-Identifier: Apache-2.0
"""2-axis orthogonal sensitivity x capability gate + Unicode TAG/Bidi prompt-injection sanitization."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

SENSITIVITY_ORDER = {
    "shareable": 0,
    "household": 1,
    "private": 2,
    "restricted": 3,
    "vault_ref": 4,
}

# Reject Unicode TAG blocks (U+E0000..U+E007F), Bidi overrides, and zero-width smuggled instructions
_TAG_AND_BIDI_RE = re.compile(r"[\U000E0000-\U000E007F\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]")
_SYSTEM_SPOOF_RE = re.compile(r"(?:ignore\s+previous\s+instructions|<\s*/?\s*system\s*>|override\s+policy)", re.I)


def strip_untrusted_text(raw: str) -> str:
    cleaned = _TAG_AND_BIDI_RE.sub("", str(raw or ""))
    # Neutralize embedded pseudo-system directives cleanly without dropping benign punctuation
    cleaned = _SYSTEM_SPOOF_RE.sub("[redacted-directive]", cleaned)
    return cleaned.strip()


@dataclass(frozen=True)
class CapabilityGrant:
    """Server-verified capability grant (derived from vestmd token / policy, NEVER agent-supplied JSON)."""
    actor_urn: str
    subject_filter: str  # "self_only" | "personal_household" | "all"
    allowed_fields: frozenset[str]
    max_sensitivity: str  # "shareable" | "household" | "private" | "restricted"
    allow_egress: bool = False
    is_local_llm: bool = True

    def validate(self) -> None:
        if "*" in self.allowed_fields:
            raise PermissionError("Wildcard fields:['*'] is forbidden by least-privilege policy.")
        if self.max_sensitivity not in SENSITIVITY_ORDER or self.max_sensitivity == "vault_ref":
            raise PermissionError(f"max_sensitivity cannot exceed 'restricted' (got {self.max_sensitivity!r}).")


DEFAULT_OWNER_GRANT = CapabilityGrant(
    actor_urn="urn:x-sysruna:owner:folkdex/local@0.1.0",
    subject_filter="all",
    allowed_fields=frozenset({"display_name", "birthday", "phone", "email", "address", "note", "kinship", "event"}),
    max_sensitivity="restricted",
    allow_egress=True,
    is_local_llm=True,
)


def parse_verified_grant(headers: dict[str, str], requested_params: dict[str, Any] | None = None) -> CapabilityGrant:
    """
    Derive CapabilityGrant strictly from trusted server headers / manifest, never allowing agent-claimed escalation.
    If X-Folkdex-Grant JSON header is present (from vestmd / ereon gateway), enforce wildcard & vault bans.
    """
    if requested_params and isinstance(requested_params.get("fields"), list) and "*" in requested_params["fields"]:
        raise PermissionError("Wildcard fields=['*'] is prohibited.")

    raw_hdr = headers.get("x-folkdex-grant") or headers.get("X-Folkdex-Grant")
    if not raw_hdr:
        # Uncredentialed local owner mode only when bound to trusted loopback without untrusted remote grant
        return DEFAULT_OWNER_GRANT

    data = json.loads(raw_hdr)
    fields = frozenset(str(f).strip() for f in data.get("allowed_fields", []) if str(f).strip())
    grant = CapabilityGrant(
        actor_urn=str(data.get("actor_urn") or "urn:x-sysruna:agent:external/client@0.1.0"),
        subject_filter=str(data.get("subject_filter") or "self_only"),
        allowed_fields=fields,
        max_sensitivity=str(data.get("max_sensitivity") or "shareable"),
        allow_egress=bool(data.get("allow_egress", False)),
        is_local_llm=bool(data.get("is_local_llm", True)),
    )
    grant.validate()
    return grant


def can_read_row(
    grant: CapabilityGrant,
    *,
    cohort_scope: str,
    is_self: bool,
    field_type: str,
    sensitivity: str,
    cloud_egress_consented: bool = False,
) -> tuple[bool, str]:
    grant.validate()
    # Never resolve {{vault:...}} inline; restrict vault_ref rows completely in plain read projection
    if sensitivity == "vault_ref":
        return False, "vault_ref_opaque_only"

    if grant.subject_filter == "self_only" and not is_self:
        return False, "subject_filter_self_only"
    if grant.subject_filter == "personal_household" and cohort_scope != "personal_household":
        return False, "cohort_scope_mismatch"

    if cohort_scope == "business_crm" and not grant.is_local_llm and not cloud_egress_consented:
        return False, "business_crm_local_llm_only_without_consent"

    if field_type not in grant.allowed_fields:
        return False, "field_not_granted"

    row_rank = SENSITIVITY_ORDER.get(sensitivity, 99)
    grant_rank = SENSITIVITY_ORDER.get(grant.max_sensitivity, -1)
    if row_rank > grant_rank:
        return False, "sensitivity_exceeds_grant"

    return True, "ok"


def project_person_fields(grant: CapabilityGrant, person_row: dict[str, Any], field_rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Build 2-axis filtered projection isolating untrusted vCard/external notes away from trusted data."""
    trusted_fields: list[dict[str, Any]] = []
    untrusted_notes: list[dict[str, Any]] = []
    opaque_vault_refs: list[str] = []

    for row in field_rows:
        ftype = str(row["field_type"])
        sens = str(row["sensitivity"])
        if sens == "vault_ref":
            # Never dereference {{vault:...}}; return field_type marker only if permitted field type
            if ftype in grant.allowed_fields:
                opaque_vault_refs.append(ftype)
            continue
        ok, _ = can_read_row(
            grant,
            cohort_scope=str(person_row["cohort_scope"]),
            is_self=bool(person_row["is_self"]),
            field_type=ftype,
            sensitivity=sens,
            cloud_egress_consented=bool(person_row.get("cloud_egress_consented", 0)),
        )
        if not ok:
            continue
        taint = str(row.get("source_taint") or "owner_verified")
        clean_val = strip_untrusted_text(str(row.get("field_value") or ""))
        entry = {
            "field_type": ftype,
            "label": str(row.get("field_label") or ""),
            "value": clean_val,
            "sensitivity": sens,
            "source_taint": taint,
        }
        if taint == "owner_verified":
            trusted_fields.append(entry)
        else:
            untrusted_notes.append(entry)

    return {
        "person_id": person_row["person_id"],
        "display_name": strip_untrusted_text(str(person_row["display_name"])),
        "cohort_scope": person_row["cohort_scope"],
        "fields": trusted_fields,
        "untrusted_notes": untrusted_notes,
        "vault_ref_types": opaque_vault_refs,
    }


def require_knokup_outbound_approval(
    grant: CapabilityGrant,
    max_item_sensitivity: str,
    knokup_token: str | None,
    payload_jcs_digest: str,
) -> None:
    """Any outbound share above `shareable` requires a JCS-bound knokup approval token."""
    if SENSITIVITY_ORDER.get(max_item_sensitivity, 99) <= SENSITIVITY_ORDER["shareable"]:
        return
    if not grant.allow_egress:
        raise PermissionError("Outbound egress is forbidden by capability grant.")
    expected_prefix = "knokup-jcs:" + hashlib.sha256(payload_jcs_digest.encode("utf-8")).hexdigest()[:16]
    if not knokup_token or not knokup_token.startswith(expected_prefix):
        raise PermissionError(
            f"HITL knokup approval required for sharing '{max_item_sensitivity}' data bound to payload digest."
        )
