# SPDX-License-Identifier: Apache-2.0
"""Korean Civil Act (Arts. 767-777) 5-State FSM + 0-1 BFS Kinship Resolution Engine."""
from __future__ import annotations

import heapq
import sqlite3
from dataclasses import dataclass
from typing import Any

# 5 states distinguishing Korean statutory blood/affinity from customary 사돈 (SADON_CUSTOMARY)
STATE_BLOOD = "BLOOD"
STATE_BLOOD_SPOUSE = "BLOOD_SPOUSE"
STATE_SPOUSE_BLOOD = "SPOUSE_BLOOD"
STATE_SPOUSE_BLOOD_SPOUSE = "SPOUSE_BLOOD_SPOUSE"
STATE_SADON = "SADON_CUSTOMARY"


@dataclass(frozen=True)
class _Step:
    to_id: str
    kind: str  # "up" (parent), "down" (child), "spouse"
    weight: int  # 0 for spouse, 1 for parent/child step
    via_adopted: bool


def _is_active_spouse_edge(edge: sqlite3.Row, active_remarriages: set[str]) -> bool:
    """Civil Act Art. 775: Divorce ends affinity immediately; bereavement retains affinity unless survivor remarries."""
    if edge["ended_at"] is None:
        return True
    reason = edge["end_reason"]
    if reason == "bereavement":
        # Check if EITHER party entered a subsequent active spouse_of edge after bereavement -> terminates Art. 775(2)
        u = str(edge["from_person_id"])
        v = str(edge["to_person_id"])
        if u in active_remarriages or v in active_remarriages:
            return False
        return True
    return False


def _load_kinship_graph(conn: sqlite3.Connection) -> tuple[dict[str, dict[str, Any]], dict[str, list[_Step]]]:
    people = {
        str(r["person_id"]): dict(r)
        for r in conn.execute("SELECT * FROM persons").fetchall()
    }
    edges = conn.execute(
        "SELECT * FROM edges WHERE edge_type IN ('parent_of', 'adoptive_parent_of', 'spouse_of')"
    ).fetchall()

    # Track persons who have an active marriage AND also had an earlier ended marriage (remarriage check Art. 775(2))
    active_spouse_people: set[str] = set()
    ended_spouse_people: set[str] = set()
    for e in edges:
        if e["edge_type"] == "spouse_of":
            if e["ended_at"] is None:
                active_spouse_people.add(str(e["from_person_id"]))
                active_spouse_people.add(str(e["to_person_id"]))
            else:
                ended_spouse_people.add(str(e["from_person_id"]))
                ended_spouse_people.add(str(e["to_person_id"]))
    remarried = active_spouse_people & ended_spouse_people

    adj: dict[str, list[_Step]] = {pid: [] for pid in people}
    seen_spouse: set[tuple[str, str]] = set()
    for e in edges:
        u = str(e["from_person_id"])
        v = str(e["to_person_id"])
        etype = str(e["edge_type"])
        if etype in ("parent_of", "adoptive_parent_of"):
            # Parent u -> child v ("down"), child v -> parent u ("up"); Art. 772 treats adoption symmetrically
            adopted = etype == "adoptive_parent_of"
            adj.setdefault(u, []).append(_Step(v, "down", 1, adopted))
            adj.setdefault(v, []).append(_Step(u, "up", 1, adopted))
        elif etype == "spouse_of" and _is_active_spouse_edge(e, remarried):
            pair = (min(u, v), max(u, v))
            if pair not in seen_spouse:
                seen_spouse.add(pair)
                adj.setdefault(u, []).append(_Step(v, "spouse", 0, False))
                adj.setdefault(v, []).append(_Step(u, "spouse", 0, False))
    return people, adj


def _next_fsm_state(cur_state: str, step_kind: str) -> str | None:
    if step_kind in ("up", "down"):
        if cur_state == STATE_BLOOD:
            return STATE_BLOOD
        if cur_state == STATE_BLOOD_SPOUSE:
            # Blood relative's spouse's blood relative -> customary 사돈 (NOT statutory 인척!)
            return STATE_SADON
        if cur_state == STATE_SPOUSE_BLOOD:
            return STATE_SPOUSE_BLOOD
        if cur_state == STATE_SPOUSE_BLOOD_SPOUSE:
            return None
        if cur_state == STATE_SADON:
            return None
    if step_kind == "spouse":
        if cur_state == STATE_BLOOD:
            # Step 0 spouse (at distance 0 before any blood move) opens SPOUSE_BLOOD branch, else BLOOD_SPOUSE
            return STATE_BLOOD_SPOUSE
        if cur_state == STATE_SPOUSE_BLOOD:
            return STATE_SPOUSE_BLOOD_SPOUSE
        return None
    return None


def _korean_title(path: list[tuple[str, str, bool]], target: dict[str, Any], style: str) -> str:
    custom = target.get("custom_honorific")
    if style == "custom_override" and custom:
        return str(custom)
    kinds = [p[1] for p in path]
    sex = target.get("sex", "U")
    if kinds == ["spouse"]:
        return "배우자"
    if kinds == ["up"]:
        return "아버지" if sex == "M" else ("어머니" if sex == "F" else "부모")
    if kinds == ["down"]:
        return "아들" if sex == "M" else ("딸" if sex == "F" else "자녀")
    if kinds == ["up", "up"]:
        return "조부/외조부" if sex == "M" else ("조모/외조모" if sex == "F" else "조부모")
    if kinds == ["up", "down"]:
        return "형제/남매"
    if kinds == ["up", "up", "down"]:
        return "백부·숙부/고모/외삼촌·이모"
    if kinds == ["up", "down", "down"]:
        return "조카"
    if kinds == ["up", "up", "down", "down"]:
        return "사촌"
    if kinds == ["up", "down", "spouse"] or kinds == ["spouse", "up", "down"]:
        return "매형·매제·형수·제수·처남·처제·시동생·시누이"
    if kinds == ["up", "down", "spouse", "up"]:
        return "사돈어른" if style == "traditional" else "사돈"
    if kinds == ["down", "spouse", "up"]:
        return "사돈"
    if kinds == ["spouse", "up"]:
        return "장인·장모/시부모"
    if kinds == ["down", "spouse"]:
        return "사위" if sex == "M" else ("며느리" if sex == "F" else "자녀의 배우자")
    if custom:
        return str(custom)
    return "친인척/관계인"


def resolve_kinship(
    conn: sqlite3.Connection,
    from_person_id: str,
    to_person_id: str,
    *,
    honorific_style: str = "modern_nikl",
) -> dict[str, Any]:
    """Compute statutory category, chon distance, path, and Korean title under Korean Civil Act Arts. 767-777."""
    people, adj = _load_kinship_graph(conn)
    if from_person_id not in people or to_person_id not in people:
        raise KeyError("Both from_person_id and to_person_id must exist.")
    if from_person_id == to_person_id:
        return {
            "category": "self",
            "statutory_eligible": True,
            "chon": 0,
            "title": "본인",
            "fsm_state": STATE_BLOOD,
            "adopted_in_path": False,
            "path": [],
        }

    # 0-1 Dijkstra over (node_id, fsm_state)
    # From start, taking a spouse immediately before any blood move enters SPOUSE_BLOOD (spouse's natal kin).
    pq: list[tuple[int, int, str, str, list[tuple[str, str, bool]]]] = []
    seq_ctr = 0
    best: dict[tuple[str, str], int] = {(from_person_id, STATE_BLOOD): 0}
    heapq.heappush(pq, (0, seq_ctr, from_person_id, STATE_BLOOD, []))

    found_solutions: list[tuple[int, str, list[tuple[str, str, bool]]]] = []

    while pq:
        dist, _, cur, state, path = heapq.heappop(pq)
        if dist > best.get((cur, state), 999):
            continue
        if cur == to_person_id and path:
            found_solutions.append((dist, state, path))
            # Prefer legal blood/inlaw shortest path over sadon if tied
            if state != STATE_SADON:
                break
            continue
        if dist >= 10:
            continue

        for st in adj.get(cur, []):
            # Prevent immediate bounce back on undirected spouse edge
            if path and st.to_id == (from_person_id if len(path) == 1 else path[-2][0]) and st.kind == "spouse":
                continue
            if st.kind == "spouse" and len(path) == 0:
                nxt_state: str | None = STATE_SPOUSE_BLOOD
            else:
                nxt_state = _next_fsm_state(state, st.kind)
            if nxt_state is None:
                continue
            nd = dist + st.weight
            key = (st.to_id, nxt_state)
            if nd < best.get(key, 999):
                best[key] = nd
                seq_ctr += 1
                heapq.heappush(pq, (nd, seq_ctr, st.to_id, nxt_state, path + [(st.to_id, st.kind, st.via_adopted)]))

    if not found_solutions:
        return {
            "category": "unrelated",
            "statutory_eligible": False,
            "chon": None,
            "title": "무관",
            "fsm_state": None,
            "adopted_in_path": False,
            "path": [],
        }

    # Prefer statutory match first, else sadon
    found_solutions.sort(key=lambda x: (x[0], 1 if x[1] == STATE_SADON else 0))
    chon, fsm_state, path = found_solutions[0]
    adopted = any(p[2] for p in path)

    # Art. 777 Statutory Scope: Blood <= 8 chon, In-law (Affinity) <= 4 chon, Spouse (0 chon)
    if path == [(to_person_id, "spouse", False)]:
        category = "legal_spouse"
        eligible = True
    elif fsm_state == STATE_BLOOD:
        eligible = chon <= 8
        category = "legal_blood" if eligible else "out_of_statutory_scope"
    elif fsm_state in (STATE_BLOOD_SPOUSE, STATE_SPOUSE_BLOOD, STATE_SPOUSE_BLOOD_SPOUSE):
        eligible = chon <= 4
        category = "legal_inlaw" if eligible else "out_of_statutory_scope"
    else:
        category = "non_kin_customary"
        eligible = False

    target = people[to_person_id]
    return {
        "category": category,
        "statutory_eligible": eligible,
        "chon": chon,
        "title": _korean_title(path, target, honorific_style),
        "fsm_state": fsm_state,
        "adopted_in_path": adopted,
        "path": [{"person_id": p[0], "step": p[1], "adopted": p[2]} for p in path],
    }
