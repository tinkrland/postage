"""the event log: what happened, in order, so an agent can poll and never miss a thing.

webhooks are the good path. this is the fallback for everything that cannot hold a
listener open: a cron job, a lambda that times out, an agent that was asleep.

one decision makes it work: `seq` is an autoincrement per tenant's log, and every read is
"give me everything after N". no timestamps to compare, no pagination cursors to expire,
no way to skip an event because two of them landed in the same second. a consumer stores
the last seq it processed and asks again.
"""
from __future__ import annotations

import json
import sqlite3

from .db import new_id, now, row_to_dict

TYPES = (
    "message.received",
    "message.sent",
    "message.bounced",
    "message.read",
    "message.labelled",
    "draft.created",
    "draft.sent",
    "address.created",
    "domain.verified",
)


def emit(conn: sqlite3.Connection, tenant_id: str, type: str, *,
         address_id: str | None = None, message_id: str | None = None,
         thread_id: str | None = None, payload: dict | None = None) -> dict:
    event_id = new_id("evt")
    cursor = conn.execute(
        "INSERT INTO events (id, tenant_id, address_id, type, message_id, thread_id,"
        " payload, created_at) VALUES (?,?,?,?,?,?,?,?)",
        (event_id, tenant_id, address_id, type, message_id, thread_id,
         json.dumps(payload or {}), now()))
    conn.commit()
    return {"seq": cursor.lastrowid, "id": event_id, "type": type,
            "address_id": address_id, "message_id": message_id,
            "thread_id": thread_id, "payload": payload or {}}


def since(conn: sqlite3.Connection, tenant_id: str, after: int = 0, *,
          address_id: str | None = None, limit: int = 100) -> dict:
    """everything after `after`, oldest first, plus the cursor to come back with."""
    sql = "SELECT * FROM events WHERE tenant_id = ? AND seq > ?"
    params: list = [tenant_id, after]
    if address_id:
        sql += " AND (address_id = ? OR address_id IS NULL)"
        params.append(address_id)
    sql += " ORDER BY seq LIMIT ?"
    params.append(limit)
    rows = [row_to_dict(r) for r in conn.execute(sql, params).fetchall()]
    for row in rows:
        row["payload"] = json.loads(row["payload"] or "{}")
    return {
        "events": rows,
        "cursor": rows[-1]["seq"] if rows else after,
        "has_more": len(rows) == limit,
    }


def latest(conn: sqlite3.Connection, tenant_id: str) -> int:
    row = conn.execute("SELECT MAX(seq) AS seq FROM events WHERE tenant_id = ?",
                       (tenant_id,)).fetchone()
    return row["seq"] or 0 if row else 0
