"""inbound resolution, with the precedence written down.

order matters, and it is not alphabetical:

    1. an exact address (inbox, alias, relay, masked, temp)
    2. the catch-all for that subdomain
    3. the catch-all for the domain
    4. nothing: rejected, and logged as rejected rather than silently dropped

aliases and relays resolve to the inbox behind them, but the *matched* address
is kept in the result so a reply can go back out through the relay instead of
exposing the inbox. a masked address resolves to its destination and never to a
postage inbox. forward rules run after resolution, so forwarding is a property
of a match, not a way to find one.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field

from . import addresses as addr
from .db import jloads


@dataclass
class Route:
    recipient: str
    action: str                     # deliver | forward | drop | reject
    matched: str                    # inbox | alias | relay | masked | temp | catch_all | none
    address_id: str | None = None
    deliver_to: str | None = None   # address id, or an external mailbox
    agent_ref: str | None = None
    reply_via: str | None = None    # keep replies on the relay/mask that received them
    extra_inboxes: list[str] = field(default_factory=list)  # a distribution alias
    forwards: list[dict] = field(default_factory=list)
    subaddress: str | None = None     # base+tag@domain: the tag, kept not discarded
    reason: str = ""
    trace: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "recipient": self.recipient,
            "action": self.action,
            "matched": self.matched,
            "address_id": self.address_id,
            "deliver_to": self.deliver_to,
            "agent_ref": self.agent_ref,
            "reply_via": self.reply_via,
            "extra_inboxes": self.extra_inboxes,
            "subaddress": self.subaddress,
            "forwards": self.forwards,
            "reason": self.reason,
            "trace": self.trace,
        }


def _domain_and_sub(recipient: str) -> tuple[str, str | None]:
    domain = recipient.split("@", 1)[1].lower()
    return domain, None


def _catch_all(conn: sqlite3.Connection, recipient: str) -> tuple[sqlite3.Row | None, str]:
    domain = recipient.split("@", 1)[1].lower()
    sub = recipient.split("@", 1)[1].lower()
    # a subdomain catch-all wins over the domain one
    rows = conn.execute(
        "SELECT * FROM catch_alls WHERE enabled = 1 AND action != 'drop'", ()
    ).fetchall()
    for row in rows:
        d = conn.execute("SELECT name FROM domains WHERE id = ?", (row["domain_id"],)).fetchone()
        if not d:
            continue
        if row["scope"] == "subdomain" and row["subdomain"]:
            if sub == f"{row['subdomain']}.{d['name']}".lower():
                return row, f"subdomain catch-all on {row['subdomain']}.{d['name']}"
        elif sub == d["name"].lower():
            return row, f"domain catch-all on {d['name']}"
    return None, ""


def _forward_rules(conn: sqlite3.Connection, domain_id: str | None,
                   address_id: str | None) -> list[dict]:
    if not domain_id and not address_id:
        return []
    rows = conn.execute(
        "SELECT * FROM forward_rules WHERE enabled = 1 AND (address_id = ? OR (address_id IS NULL AND domain_id = ?))"
        " ORDER BY address_id IS NULL",
        (address_id, domain_id),
    ).fetchall()
    return [
        {"id": r["id"], "target_kind": r["target_kind"], "target": r["target"],
         "match": jloads(r["match"], {})}
        for r in rows
    ]


def _resolve_exact(conn: sqlite3.Connection, tenant_id: str, recipient: str) -> Route:
    recipient = recipient.strip().lower()
    trace: list[str] = [f"recipient {recipient}"]

    match = addr.find(conn, tenant_id, recipient)

    if match:
        trace.append(f"exact match: {match.kind} {match.address}")
        if match.kind == "temp" and match.expired:
            trace.append("temp mailbox expired")
            return Route(recipient, "drop", "temp", address_id=match.id,
                         reason="temp mailbox expired", trace=trace)
        if match.status != "active":
            trace.append(f"address is {match.status}")
            return Route(recipient, "drop", match.kind, address_id=match.id,
                         reason=f"address is {match.status}", trace=trace)

        forwards = _forward_rules(conn, match.domain_id, match.id)

        if match.kind == "inbox":
            return Route(recipient, "deliver", "inbox", address_id=match.id,
                         deliver_to=match.id, agent_ref=match.agent_ref,
                         forwards=forwards, reason="true inbox", trace=trace)

        if match.kind in ("alias", "relay"):
            parent = addr.get(conn, tenant_id, match.parent_id) if match.parent_id else None
            if not parent:
                trace.append("parent inbox missing")
                return Route(recipient, "drop", match.kind, address_id=match.id,
                             reason="parent inbox missing", trace=trace)
            trace.append(f"{match.kind} -> inbox {parent.address}")
            extra = addr.alias_targets(conn, match.id)
            if extra:
                trace.append(f"distribution alias: {len(extra)} more inboxes")
            return Route(
                recipient, "deliver", match.kind, address_id=match.id,
                deliver_to=parent.id, agent_ref=parent.agent_ref,
                reply_via=match.address if match.kind == "relay" else None,
                extra_inboxes=[target for target in extra if target != parent.id],
                forwards=forwards,
                reason=f"{match.kind} for {parent.address}", trace=trace,
            )

        if match.kind == "masked":
            trace.append(f"masked -> {match.destination}")
            return Route(recipient, "forward", "masked", address_id=match.id,
                         deliver_to=match.destination, reply_via=match.address,
                         forwards=forwards,
                         reason="masked address forwards to its destination", trace=trace)

        if match.kind == "temp":
            return Route(recipient, "deliver", "temp", address_id=match.id,
                         deliver_to=match.id, forwards=forwards,
                         reason="live temp mailbox", trace=trace)

    trace.append("no exact address")
    row, why = _catch_all(conn, recipient)
    if row:
        trace.append(why)
        domain_id = row["domain_id"]
        if row["action"] == "forward":
            forwards = _forward_rules(conn, domain_id, None)
            return Route(recipient, "forward", "catch_all", deliver_to=row["target"],
                         forwards=forwards, reason=why, trace=trace)
        if row["action"] == "relay_to_inbox":
            target = addr.find(conn, tenant_id, row["target"] or "")
            if target and target.kind == "inbox":
                trace.append(f"catch-all delivers into {target.address}")
                return Route(recipient, "deliver", "catch_all", deliver_to=target.id,
                             address_id=target.id, agent_ref=target.agent_ref,
                             reason=why, trace=trace)
            trace.append("catch-all target is not one of our inboxes")
            return Route(recipient, "reject", "catch_all", reason="catch-all target missing",
                         trace=trace)
        if row["action"] == "temp":
            trace.append("catch-all opens a temp mailbox")
            return Route(recipient, "deliver", "catch_all", deliver_to="temp",
                         reason="catch-all opens a temp mailbox", trace=trace)

    trace.append("no catch-all")
    return Route(recipient, "reject", "none", reason="no address and no catch-all", trace=trace)


def resolve(conn: sqlite3.Connection, tenant_id: str, recipient: str) -> Route:
    """exact first, then plus addressing.

    postfix calls this recipient_delimiter and strips the extension; stalwart keeps it as
    a subaddress. we keep it, because "which signup was this" is the whole reason an agent
    hands out base+something@ in the first place. the extension is a label on the message,
    never part of who the mailbox is.
    """
    route = _resolve_exact(conn, tenant_id, recipient)
    if route.action != "reject":
        return route

    local, _, domain = recipient.partition("@")
    if "+" not in local or not domain:
        return route

    base_local, _, tag = local.partition("+")
    tag = tag.strip()
    if not base_local or not tag:
        return route

    base = f"{base_local}@{domain}"
    base_route = _resolve_exact(conn, tenant_id, base)
    if base_route.action == "reject":
        route.trace.append(f"plus addressing tried {base}, also refused")
        return route

    base_route.subaddress = tag
    base_route.trace.append(f"plus addressing: {recipient} -> {base} (tag {tag})")
    return base_route
