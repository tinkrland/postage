"""domains, their records, and their health.

one place that knows how a domain is stored, which records provisioning owns,
and what "deliverable" currently means for it. the health row is deliberately
domain-wide: reputation is a shared concern, not a per-agent score.
"""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from .db import jloads, new_id, now
from .dnsauth import inspect_auth
from .policy import DEFAULT_POLICY, get_policy, set_policy

VALID_DOMAIN = r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"


class DomainError(ValueError):
    pass


def _row(conn: sqlite3.Connection, tenant_id: str, key: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM domains WHERE tenant_id = ? AND (id = ? OR name = ?)",
        (tenant_id, key, key),
    ).fetchone()


def get_domain(conn: sqlite3.Connection, tenant_id: str, key: str) -> dict:
    row = _row(conn, tenant_id, key)
    if not row:
        raise DomainError(f"no domain {key}")
    return dict(row)


def list_domains(conn: sqlite3.Connection, tenant_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM domains WHERE tenant_id = ? ORDER BY name", (tenant_id,)).fetchall()
    return [dict(r) for r in rows]


def zone_for(conn: sqlite3.Connection, address_or_domain: str) -> dict | None:
    """the zone we answer for that contains this name. longest match wins, so
    agents.example.com resolves to the example.com zone and not to something shorter."""
    name = address_or_domain.rsplit("@", 1)[-1].lower().rstrip(".")
    best = None
    for row in conn.execute("SELECT * FROM domains"):
        apex = row["name"].lower().rstrip(".")
        if name == apex or name.endswith("." + apex):
            if best is None or len(apex) > len(best["name"]):
                best = dict(row)
    return best


def add_domain(conn: sqlite3.Connection, tenant_id: str, *, name: str, registrar: str = "spaceship",
               dns_provider: str | None = None, mode: str = "managed", agent_subdomain: str = "agents",
               auto_renew: bool = False, privacy: str = "high", status: str = "pending") -> dict:
    import re
    name = name.lower().strip()
    if not re.match(VALID_DOMAIN, name):
        raise DomainError(f"'{name}' is not a registrable domain")
    if _row(conn, tenant_id, name):
        raise DomainError(f"{name} is already attached")
    did = new_id("dom")
    ts = now()
    conn.execute(
        "INSERT INTO domains (id, tenant_id, name, status, mode, registrar, dns_provider,"
        " agent_subdomain, auto_renew, privacy, dns_control, created_at, updated_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,0,?,?)",
        (did, tenant_id, name, status, mode, registrar, dns_provider or registrar,
         agent_subdomain, 1 if auto_renew else 0, privacy, ts, ts),
    )
    conn.commit()
    if not get_policy(conn, did).get("defaulted"):
        pass
    else:
        set_policy(conn, did, DEFAULT_POLICY)
    return get_domain(conn, tenant_id, did)


def mark_registered(conn: sqlite3.Connection, domain_id: str, *, nameservers: list[str] | None = None,
                    years: int = 1) -> dict:
    import time
    expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + years * 365 * 86400))
    conn.execute(
        "UPDATE domains SET status = 'registered', registered_at = ?, expires_at = ?,"
        " nameservers = COALESCE(?, nameservers), updated_at = ? WHERE id = ?",
        (now(), expires, json.dumps(nameservers) if nameservers else None, now(), domain_id),
    )
    conn.commit()
    return dict(conn.execute("SELECT * FROM domains WHERE id = ?", (domain_id,)).fetchone())


def set_mode(conn: sqlite3.Connection, domain_id: str, *, mode: str, dns_control: bool,
             status: str = "active") -> None:
    conn.execute(
        "UPDATE domains SET mode = ?, dns_control = ?, status = ?, updated_at = ? WHERE id = ?",
        (mode, 1 if dns_control else 0, status, now(), domain_id),
    )
    conn.commit()


def provisioning_records(domain: dict) -> list[dict]:
    """the record set provisioning owns. apex carries auth; the agent subdomain gets its own MX."""
    d = domain["name"]
    sub = domain.get("agent_subdomain") or "agents"
    return [
        {"name": d, "type": "MX", "value": "10 inbound.postage.email", "ttl": 3600,
         "priority": 10, "purpose": "mx", "source": "system"},
        {"name": d, "type": "TXT", "value": "v=spf1 include:postage.email ~all", "ttl": 3600,
         "purpose": "spf", "source": "system"},
        {"name": f"postage._domainkey.{d}", "type": "TXT", "value": "v=DKIM1; k=rsa; p=SIMULATED",
         "ttl": 3600, "purpose": "dkim", "source": "system"},
        {"name": f"_dmarc.{d}", "type": "TXT",
         "value": "v=DMARC1; p=quarantine; rua=mailto:dmarc@postage.email", "ttl": 3600,
         "purpose": "dmarc", "source": "system"},
        {"name": f"{sub}.{d}", "type": "MX", "value": "10 inbound.postage.email", "ttl": 3600,
         "priority": 10, "purpose": "mx", "source": "system"},
    ]


def free_forward_records(domain: dict, google_user: str) -> list[dict]:
    """the zero-cost path: registrar forwards in, Google sends out."""
    d = domain["name"]
    return [
        {"name": f"google._domainkey.{d}", "type": "TXT",
         "value": "v=DKIM1; k=rsa; p=SIMULATED_GOOGLE", "ttl": 3600,
         "purpose": "dkim", "source": "system"},
        {"name": f"_dmarc.{d}", "type": "TXT", "value": "v=DMARC1; p=none", "ttl": 3600,
         "purpose": "dmarc", "source": "system"},
        {"name": d, "type": "TXT", "value": "v=spf1 include:_spf.google.com ~all", "ttl": 3600,
         "purpose": "spf", "source": "system"},
        {"name": d, "type": "MX", "value": f"10 mail.{d}", "ttl": 3600, "priority": 10,
         "purpose": "mx", "source": "system",
         "note": f"registrar forwards everything here to {google_user}"},
    ]


def write_records(conn: sqlite3.Connection, domain: dict, records: list[dict]) -> list[dict]:
    out = []
    for r in records:
        existing = conn.execute(
            "SELECT * FROM dns_records WHERE domain_id = ? AND name = ? AND type = ?",
            (domain["id"], r["name"], r["type"]),
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE dns_records SET value = ?, ttl = ?, priority = ?, purpose = ?,"
                " source = ?, updated_at = ? WHERE id = ?",
                (r["value"], r.get("ttl", 3600), r.get("priority"), r.get("purpose", "custom"),
                 r.get("source", "postage"), now(), existing["id"]),
            )
            out.append({**dict(existing), **r, "id": existing["id"], "action": "updated"})
        else:
            rid = new_id("rec")
            conn.execute(
                "INSERT INTO dns_records (id, domain_id, name, type, value, ttl, priority,"
                " purpose, source, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (rid, domain["id"], r["name"], r["type"], r["value"], r.get("ttl", 3600),
                 r.get("priority"), r.get("purpose", "custom"), r.get("source", "postage"),
                 now(), now()),
            )
            out.append({**r, "id": rid, "action": "created"})
    conn.commit()
    return out


def records(conn: sqlite3.Connection, domain_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM dns_records WHERE domain_id = ? ORDER BY name, type", (domain_id,)
    ).fetchall()
    return [dict(r) for r in rows]


def refresh_health(conn: sqlite3.Connection, domain: dict) -> dict:
    report = inspect_auth(domain["name"], records(conn, domain["id"]))
    conn.execute(
        "INSERT INTO domain_health (domain_id, mx, spf, dkim, dmarc, reputation, last_checked_at)"
        " VALUES (?,?,?,?,?,?,?) ON CONFLICT(domain_id) DO UPDATE SET mx=excluded.mx,"
        " spf=excluded.spf, dkim=excluded.dkim, dmarc=excluded.dmarc,"
        " reputation=excluded.reputation, last_checked_at=excluded.last_checked_at",
        (domain["id"], report["mx"], report["spf"], report["dkim"], report["dmarc"],
         report["deliverability"], now()),
    )
    conn.commit()
    return report


def health(conn: sqlite3.Connection, domain_id: str) -> dict:
    row = conn.execute("SELECT * FROM domain_health WHERE domain_id = ?", (domain_id,)).fetchone()
    if not row:
        return {"mx": "unknown", "spf": "unknown", "dkim": "unknown", "dmarc": "unknown",
                "reputation": "unknown", "bounce_rate": 0, "complaint_rate": 0}
    return dict(row)


def serialize(conn: sqlite3.Connection, domain: dict) -> dict[str, Any]:
    policy = get_policy(conn, domain["id"])
    counts = conn.execute(
        "SELECT kind, COUNT(*) AS n FROM addresses WHERE domain_id = ? GROUP BY kind", (domain["id"],)
    ).fetchall()
    return {
        "id": domain["id"],
        "name": domain["name"],
        "status": domain["status"],
        "mode": domain["mode"],
        "registrar": domain["registrar"],
        "dns_provider": domain["dns_provider"],
        "agent_subdomain": domain["agent_subdomain"],
        "nameservers": jloads(domain["nameservers"], []),
        "auto_renew": bool(domain["auto_renew"]),
        "privacy": domain["privacy"],
        "registered_at": domain["registered_at"],
        "expires_at": domain["expires_at"],
        "dns_control": bool(domain["dns_control"]),
        "dns_policy": {
            "allowed_types": policy["allowed_types"],
            "allowed_names": policy["allowed_names"],
            "allow_apex": policy["allow_apex"],
            "min_ttl": policy["min_ttl"],
            "max_ttl": policy["max_ttl"],
            "max_records": policy["max_records"],
        },
        "deliverability": health(conn, domain["id"]),
        "addresses": {c["kind"]: c["n"] for c in counts},
    }
