"""the addresses we must not write to again.

a hard bounce is a fact about an address, not about one message: the mailbox does
not exist, and a second attempt costs reputation with the receiving host. a complaint
is stronger still. so both land here, and every later send refuses before it builds
a message, which is the only place where refusing is cheap.

reason is one of:
    hard_bounce  the remote said 5xx about the mailbox
    complaint    someone marked mail from us as spam
    manual       a person decided
"""
from __future__ import annotations

import sqlite3

from .db import new_id, now, row_to_dict

# a complaint outranks a bounce, and a manual entry outranks nothing: the ranking
# is what stops a later, weaker event from downgrading a stronger one
STRENGTH = {"manual": 1, "hard_bounce": 2, "complaint": 3}
REASONS = tuple(STRENGTH)


class SuppressedError(Exception):
    """raised instead of sending, with the addresses that are suppressed."""

    code = "recipient_suppressed"

    def __init__(self, addresses: list[dict]):
        self.addresses = addresses
        names = ", ".join(a["address"] for a in addresses)
        super().__init__(f"recipient_suppressed: {names}")

    def to_dict(self) -> dict:
        return {"error": self.code, "addresses": self.addresses,
                "hint": "release one with: postage suppression rm <address>"}


def add(conn: sqlite3.Connection, tenant_id: str, address: str, *, reason: str,
        detail: str = "", source: str = "system") -> dict:
    if reason not in REASONS:
        raise ValueError(f"reason must be one of {', '.join(REASONS)}")
    address = address.strip().lower()
    if "@" not in address:
        raise ValueError(f"{address} is not an address")
    existing = conn.execute(
        "SELECT * FROM suppressions WHERE tenant_id = ? AND address = ?",
        (tenant_id, address)).fetchone()
    if existing:
        # a complaint outranks a bounce, and a bounce outranks nothing: keep the
        # strongest reason rather than letting a later soft event downgrade it
        if STRENGTH[reason] > STRENGTH[existing["reason"]]:
            conn.execute("UPDATE suppressions SET reason = ?, detail = ?, source = ? WHERE id = ?",
                         (reason, detail[:500], source, existing["id"]))
            conn.commit()
        return row_to_dict(conn.execute("SELECT * FROM suppressions WHERE id = ?",
                                        (existing["id"],)).fetchone())
    suppression_id = new_id("sup")
    conn.execute(
        "INSERT INTO suppressions (id, tenant_id, address, reason, detail, source, created_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (suppression_id, tenant_id, address, reason, detail[:500], source, now()))
    conn.commit()
    return row_to_dict(conn.execute("SELECT * FROM suppressions WHERE id = ?",
                                    (suppression_id,)).fetchone())


def remove(conn: sqlite3.Connection, tenant_id: str, address: str) -> dict:
    address = address.strip().lower()
    cursor = conn.execute("DELETE FROM suppressions WHERE tenant_id = ? AND address = ?",
                          (tenant_id, address))
    conn.commit()
    if not cursor.rowcount:
        raise ValueError(f"{address} was not suppressed")
    return {"address": address, "released": True}


def listing(conn: sqlite3.Connection, tenant_id: str, limit: int = 200) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM suppressions WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?",
        (tenant_id, limit)).fetchall()
    return [row_to_dict(r) for r in rows]


def blocked(conn: sqlite3.Connection, tenant_id: str, addresses: list[str]) -> list[dict]:
    """the ones in this batch that must not be written to. one query, not a loop."""
    wanted = [a.strip().lower() for a in addresses if a and "@" in a]
    if not wanted:
        return []
    marks = ",".join("?" * len(wanted))
    rows = conn.execute(
        f"SELECT * FROM suppressions WHERE tenant_id = ? AND address IN ({marks})",
        (tenant_id, *wanted)).fetchall()
    return [row_to_dict(r) for r in rows]


def check(conn: sqlite3.Connection, tenant_id: str, addresses: list[str]) -> None:
    hits = blocked(conn, tenant_id, addresses)
    if hits:
        raise SuppressedError(hits)
