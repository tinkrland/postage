"""dns scope engine.

programmatic dns is the most dangerous thing this package can hand out: one
careless write can delete MX and take the whole domain's mail down. so control
is granted per domain and then narrowed four ways, and every write is checked
before any provider call:

    type    only these record types
    name    only this name, or this subtree, or anything
    apex    usually locked, because MX/SPF/DKIM/DMARC live there
    purpose records provisioning owns are refused outright

a refusal returns a code the caller can act on, not a stack trace.
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from typing import Any

from .db import jloads, now

PROTECTED_PURPOSES = ["mx", "spf", "dkim", "dmarc", "verification"]
VALID_TYPES = ["A", "AAAA", "CNAME", "TXT", "MX", "SRV", "CAA"]

DEFAULT_POLICY: dict[str, Any] = {
    "allowed_types": ["A", "AAAA", "CNAME", "TXT", "MX"],
    "allowed_names": ["*"],
    "allow_apex": False,
    "min_ttl": 300,
    "max_ttl": 86400,
    "max_records": 50,
    "protected_purposes": PROTECTED_PURPOSES,
}


@dataclass
class Decision:
    allowed: bool
    code: str
    reason: str
    normalized: dict | None = None
    detail: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"allowed": self.allowed, "code": self.code, "reason": self.reason,
                "normalized": self.normalized, "detail": self.detail}


def get_policy(conn: sqlite3.Connection, domain_id: str) -> dict:
    row = conn.execute("SELECT * FROM dns_policies WHERE domain_id = ?", (domain_id,)).fetchone()
    if not row:
        return dict(DEFAULT_POLICY, domain_id=domain_id, defaulted=True)
    return {
        "domain_id": domain_id,
        "allowed_types": jloads(row["allowed_types"], []),
        "allowed_names": jloads(row["allowed_names"], []),
        "allow_apex": bool(row["allow_apex"]),
        "min_ttl": row["min_ttl"],
        "max_ttl": row["max_ttl"],
        "max_records": row["max_records"],
        "protected_purposes": jloads(row["protected_purposes"], PROTECTED_PURPOSES),
        "updated_at": row["updated_at"],
        "defaulted": False,
    }


def set_policy(conn: sqlite3.Connection, domain_id: str, patch: dict) -> dict:
    current = get_policy(conn, domain_id)
    merged = {**DEFAULT_POLICY, **current, **{k: v for k, v in patch.items() if v is not None}}
    if "allowed_types" in patch and patch["allowed_types"]:
        bad = [t for t in patch["allowed_types"] if str(t).upper() not in VALID_TYPES]
        if bad:
            raise ValueError(f"unsupported record types: {', '.join(bad)}")
        merged["allowed_types"] = [str(t).upper() for t in patch["allowed_types"]]
    conn.execute(
        "INSERT INTO dns_policies (domain_id, allowed_types, allowed_names, allow_apex, min_ttl,"
        " max_ttl, max_records, protected_purposes, updated_at) VALUES (?,?,?,?,?,?,?,?,?)"
        " ON CONFLICT(domain_id) DO UPDATE SET allowed_types=excluded.allowed_types,"
        " allowed_names=excluded.allowed_names, allow_apex=excluded.allow_apex,"
        " min_ttl=excluded.min_ttl, max_ttl=excluded.max_ttl, max_records=excluded.max_records,"
        " protected_purposes=excluded.protected_purposes, updated_at=excluded.updated_at",
        (domain_id, json.dumps(merged["allowed_types"]), json.dumps(merged["allowed_names"]),
         1 if merged["allow_apex"] else 0, int(merged["min_ttl"]), int(merged["max_ttl"]),
         int(merged["max_records"]), json.dumps(merged["protected_purposes"]), now()),
    )
    conn.commit()
    return get_policy(conn, domain_id)


def name_matches(allowed: list[str], rel: str) -> bool:
    for entry in allowed:
        e = str(entry).lower().rstrip(".")
        if e == "*":
            return True
        if e.endswith(".*"):
            base = e[:-2]
            if rel == base or rel.endswith("." + base):
                return True
        elif rel == e:
            return True
    return False


def classify_name(name: str, zone: str) -> tuple[str | None, str]:
    """returns (relative name or None if foreign, reason)"""
    raw = (name or "").lower().rstrip(".")
    zone = zone.lower()
    if raw in ("", "@", zone):
        return "", "apex"
    if raw.endswith("." + zone):
        return raw[: -(len(zone) + 1)], "subdomain"
    if "." not in raw:
        return raw, "relative label"
    return None, "outside the zone"


def authorize(policy: dict, domain: dict, record: dict, *, existing: dict | None = None,
              record_count: int = 0) -> Decision:
    name = record.get("name") or (existing or {}).get("name") or ""
    rtype = str(record.get("type") or (existing or {}).get("type") or "").upper()
    ttl = int(record.get("ttl") or (existing or {}).get("ttl") or 3600)
    purpose = record.get("purpose") or (existing or {}).get("purpose") or "custom"

    if not domain.get("dns_control"):
        return Decision(False, "dns_control_disabled",
                        "programmatic dns control is switched off for this domain")

    rel, kind = classify_name(name, domain["name"])
    if rel is None:
        return Decision(False, "out_of_zone", f"{name} is outside {domain['name']}")

    if kind == "apex" and not policy["allow_apex"]:
        return Decision(False, "apex_locked",
                        "apex records are reserved; publish them through provisioning or a subdomain")

    if rel and not name_matches(policy["allowed_names"], rel):
        return Decision(False, "name_not_allowed", f"'{rel}' is outside the allowed scope",
                        detail={"allowed_names": policy["allowed_names"]})

    if rtype not in policy["allowed_types"]:
        return Decision(False, "type_not_allowed", f"{rtype} is not in the allowed set",
                        detail={"allowed_types": policy["allowed_types"]})

    if ttl < policy["min_ttl"] or ttl > policy["max_ttl"]:
        return Decision(False, "ttl_out_of_range",
                        f"ttl must be between {policy['min_ttl']} and {policy['max_ttl']}",
                        detail={"ttl": ttl})

    if purpose != "custom" and purpose in policy["protected_purposes"]:
        return Decision(False, "protected_purpose",
                        f"'{purpose}' records belong to the provisioning flow")

    if existing and existing.get("source") == "system":
        return Decision(False, "system_record",
                        "record was written by provisioning and cannot be changed here")

    if not existing and record_count >= policy["max_records"]:
        return Decision(False, "record_cap", f"record cap of {policy['max_records']} reached")

    return Decision(True, "ok", "within scope",
                    normalized={"name": rel or "@", "type": rtype, "ttl": ttl, "purpose": purpose})
