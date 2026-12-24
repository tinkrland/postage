"""configuration and first-run bootstrap: one tenant, three api keys, one secret."""
from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3

from .db import new_id, now

SURFACES = {
    "domain_api": ["domains:read", "domains:write", "domains:register"],
    "dns_api": ["dns:read", "dns:write", "dns:policy"],
    "mail_api": ["mail:read", "mail:write", "mail:send", "mail:provision"],
}


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def mint_key(conn: sqlite3.Connection, tenant_id: str, surface: str,
             label: str | None = None, scopes: list[str] | None = None) -> dict:
    if surface not in SURFACES:
        raise ValueError(f"unknown surface {surface}")
    prefix = surface.replace("_api", "")
    key = f"{prefix}_{secrets.token_urlsafe(24)}"
    granted = [s for s in (scopes or SURFACES[surface]) if s in SURFACES[surface]]
    conn.execute(
        "INSERT INTO api_keys (id, tenant_id, surface, key_hash, scopes, label, created_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (new_id("key"), tenant_id, surface, hash_key(key), ",".join(granted), label, now()),
    )
    conn.commit()
    return {"surface": surface, "key": key, "scopes": granted}


def key_surface(key: str) -> str | None:
    """which surface a bearer token belongs to, without a database round trip.
    used only to let the ingest endpoint accept our own mail key."""
    prefix = key.split("_", 1)[0]
    surface = f"{prefix}_api"
    return surface if surface in SURFACES else None


def ingest_secret() -> str:
    return os.environ.get("POSTAGE_INGEST_SECRET", "dev_ingest_secret")


def ensure_tenant(conn: sqlite3.Connection, name: str = "satchel") -> dict:
    row = conn.execute("SELECT * FROM tenants LIMIT 1").fetchone()
    if row:
        keys = {}
        for surface in SURFACES:
            keys[surface] = "<existing key: mint a new one with `postage key mint " + surface + "`>"
        return {"tenant_id": row["id"], "created": False, "keys": keys}
    tenant_id = new_id("ten")
    conn.execute("INSERT INTO tenants (id, name, created_at) VALUES (?,?,?)",
                 (tenant_id, name, now()))
    conn.commit()
    keys = {surface: mint_key(conn, tenant_id, surface, "bootstrap")["key"] for surface in SURFACES}
    return {"tenant_id": tenant_id, "created": True, "keys": keys}
