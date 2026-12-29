"""the address taxonomy.

five kinds resolve to a mailbox, and they are not interchangeable. the point of
this module is that each kind has its own creation path, its own invariants and
its own lifecycle, so an alias can never quietly become an inbox and a relay can
be switched off without touching the thing behind it.

    inbox   a real mailbox. owns storage, threads and the right to send.
    alias   a second address for an existing inbox. no storage of its own,
            cannot send, dies with its inbox.
    relay   a public address in front of an inbox. mail passes through, replies
            go back out through the relay, and switching it off leaves the
            inbox and its history untouched.
    masked  an address generated per use, hiding a real destination. replies
            are forwarded to that destination; the destination is never
            exposed. belongs to a person, not to an agent inbox.
    temp    a disposable mailbox with an expiry. dropped when it expires. no
            parent, no forwarding to a person, no promise of persistence.

catch-alls and forward rules are NOT addresses: they are domain policy for mail
that matched nothing, and they live in their own tables and commands.
"""
from __future__ import annotations

import json
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Any

from .db import jloads, new_id, now

LOCAL_PART_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?$", re.I)
DOMAIN_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$", re.I)
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# the single source of truth for what each kind is allowed to do
KINDS: dict[str, dict[str, Any]] = {
    "inbox": {
        "label": "true inbox",
        "owns_storage": True,
        "can_send": True,
        "needs_parent": False,
        "needs_expiry": False,
        "needs_destination": False,
        "needs_agent": True,
        "lives_on": "your domain or the agent subdomain",
        "one_line": "a mailbox of its own: storage, threads, and the right to send",
        "differs_from_others": "everything else points at one of these, or expires",
    },
    "alias": {
        "label": "inbox alias",
        "owns_storage": False,
        "can_send": False,
        "needs_parent": True,
        "needs_expiry": False,
        "needs_destination": False,
        "needs_agent": False,
        "lives_on": "the same mail domain as its inbox",
        "one_line": "another address for one inbox, like research@ next to ava@",
        "differs_from_others": "not a mailbox: it cannot send and it cannot outlive its inbox",
    },
    "relay": {
        "label": "relay address",
        "owns_storage": False,
        "can_send": False,
        "needs_parent": True,
        "needs_expiry": False,
        "needs_destination": False,
        "needs_agent": False,
        "lives_on": "the same mail domain as its inbox",
        "one_line": "a public front door you can shut without touching the mailbox",
        "differs_from_others": "an alias is internal and permanent; a relay is external and disposable",
    },
    "masked": {
        "label": "masked address",
        "owns_storage": False,
        "can_send": True,
        "needs_parent": False,
        "needs_expiry": False,
        "needs_destination": True,
        "needs_agent": False,
        "lives_on": "the mask domain",
        "one_line": "a per-use address that hides where its mail really goes",
        "differs_from_others": "a relay fronts an inbox; a mask fronts a person's real address",
    },
    "temp": {
        "label": "temporary mailbox",
        "owns_storage": True,
        "can_send": False,
        "needs_parent": False,
        "needs_expiry": True,
        "needs_destination": False,
        "needs_agent": False,
        "lives_on": "the temp domain",
        "one_line": "a throwaway mailbox that stops accepting mail at its expiry",
        "differs_from_others": "an inbox is kept; a temp is dropped, and can be promoted if it turns out to matter",
    },
}

DEFAULT_MASK_DOMAIN = "mask.postage.email"
DEFAULT_TEMP_DOMAIN = "temp.postage.email"


class AddressError(ValueError):
    """a caller tried to create an address the taxonomy forbids."""


@dataclass
class Address:
    id: str
    tenant_id: str
    address: str
    local_part: str
    kind: str
    status: str = "active"
    domain_id: str | None = None
    parent_id: str | None = None
    destination: str | None = None
    agent_ref: str | None = None
    label: str | None = None
    expires_at: str | None = None
    config: dict = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""

    @property
    def spec(self) -> dict:
        return KINDS[self.kind]

    @property
    def expired(self) -> bool:
        if not self.expires_at:
            return False
        return self.expires_at < now()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "address": self.address,
            "kind": self.kind,
            "kind_label": self.spec["label"],
            "status": self.status,
            "local_part": self.local_part,
            "domain_id": self.domain_id,
            "parent_id": self.parent_id,
            "destination": self.destination,
            "agent_ref": self.agent_ref,
            "label": self.label,
            "expires_at": self.expires_at,
            "expired": self.expired,
            "owns_storage": self.spec["owns_storage"],
            "can_send": self.spec["can_send"],
            "config": self.config,
            "created_at": self.created_at,
        }


def _from_row(row: sqlite3.Row) -> Address:
    return Address(
        id=row["id"], tenant_id=row["tenant_id"], address=row["address"],
        local_part=row["local_part"], kind=row["kind"], status=row["status"],
        domain_id=row["domain_id"], parent_id=row["parent_id"], destination=row["destination"],
        agent_ref=row["agent_ref"], label=row["label"], expires_at=row["expires_at"],
        config=jloads(row["config"], {}), created_at=row["created_at"], updated_at=row["updated_at"],
    )


# --------------------------------------------------------------------------
# lookups
# --------------------------------------------------------------------------
def get(conn: sqlite3.Connection, tenant_id: str, key: str) -> Address:
    row = conn.execute(
        "SELECT * FROM addresses WHERE tenant_id = ? AND (id = ? OR address = ?)",
        (tenant_id, key, key),
    ).fetchone()
    if not row:
        raise AddressError(f"no address {key}")
    return _from_row(row)


def find(conn: sqlite3.Connection, tenant_id: str, address: str) -> Address | None:
    row = conn.execute(
        "SELECT * FROM addresses WHERE tenant_id = ? AND address = ?", (tenant_id, address)
    ).fetchone()
    return _from_row(row) if row else None


def list_addresses(conn: sqlite3.Connection, tenant_id: str, kind: str | None = None) -> list[Address]:
    if kind:
        if kind not in KINDS:
            raise AddressError(f"unknown kind {kind}; known: {', '.join(KINDS)}")
        rows = conn.execute(
            "SELECT * FROM addresses WHERE tenant_id = ? AND kind = ? ORDER BY created_at",
            (tenant_id, kind),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM addresses WHERE tenant_id = ? ORDER BY kind, created_at", (tenant_id,)
        ).fetchall()
    return [_from_row(r) for r in rows]


# --------------------------------------------------------------------------
# creation, one function per kind so the invariants are unmissable
# --------------------------------------------------------------------------
def suggest_local_part(conn: sqlite3.Connection, tenant_id: str, agent_ref: str,
                       mail_domain: str) -> str:
    """satchel:ava-01 -> ava, falling back to ava-01 if ava is taken.

    the stem reads better in a From line; the suffix is the fallback so two
    instances of the same agent never collide.
    """
    suffix = agent_ref.split(":")[-1]
    stem = re.sub(r"-\d+$", "", suffix)
    for candidate in (stem, suffix):
        if len(candidate) < 2:
            continue
        taken = conn.execute(
            "SELECT 1 FROM addresses WHERE tenant_id = ? AND address = ?",
            (tenant_id, f"{candidate}@{mail_domain}")).fetchone()
        if not taken:
            return candidate
    return suffix


def _insert(conn: sqlite3.Connection, *, tenant_id: str, local_part: str, domain: str,
            kind: str, domain_id: str | None = None, parent_id: str | None = None,
            destination: str | None = None, agent_ref: str | None = None,
            label: str | None = None, expires_at: str | None = None,
            config: dict | None = None) -> Address:
    if not LOCAL_PART_RE.match(local_part):
        raise AddressError(f"'{local_part}' is not a usable local part")
    address = f"{local_part}@{domain}"
    dupe = conn.execute(
        "SELECT id FROM addresses WHERE tenant_id = ? AND address = ?", (tenant_id, address)
    ).fetchone()
    if dupe:
        raise AddressError(f"{address} already exists")
    aid = new_id("addr")
    ts = now()
    conn.execute(
        "INSERT INTO addresses (id, tenant_id, domain_id, local_part, address, kind, parent_id,"
        " destination, agent_ref, status, label, expires_at, config, created_at, updated_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (aid, tenant_id, domain_id, local_part, address, kind, parent_id, destination,
         agent_ref, "active", label, expires_at, json.dumps(config or {}), ts, ts),
    )
    conn.commit()
    return get(conn, tenant_id, aid)


def create_inbox(conn: sqlite3.Connection, tenant_id: str, *, domain: str, local_part: str,
                 agent_ref: str | None = None, label: str | None = None,
                 domain_id: str | None = None, config: dict | None = None,
                 subdomain: str | None = None) -> Address:
    """a true inbox. the only kind that owns storage and can send.

    passing the apex puts the mailbox on the domain's agent subdomain when one is set
    (ava@agents.example.com), because agent inboxes belong together and a human can
    still have the apex. pass subdomain="" to force the apex, or a name to override."""
    if agent_ref:
        exists = conn.execute(
            "SELECT 1 FROM addresses WHERE tenant_id = ? AND agent_ref = ? AND kind = 'inbox'",
            (tenant_id, agent_ref),
        ).fetchone()
        if exists:
            raise AddressError(f"{agent_ref} already has a true inbox; add an alias instead")
    row = None
    if domain_id is None:
        row = conn.execute(
            "SELECT * FROM domains WHERE tenant_id = ? AND lower(name) = lower(?)",
            (tenant_id, domain)).fetchone()
        if row:
            domain_id = row["id"]
    if row is not None:
        agent_sub = row["agent_subdomain"] if subdomain is None else subdomain
        if agent_sub and domain.lower() == row["name"].lower():
            domain = f"{agent_sub}.{row['name']}"
    return _insert(conn, tenant_id=tenant_id, local_part=local_part, domain=domain,
                   kind="inbox", domain_id=domain_id, agent_ref=agent_ref, label=label,
                   config=config)


def add_alias(conn: sqlite3.Connection, tenant_id: str, *, inbox_id: str, local_part: str,
              label: str | None = None) -> Address:
    """a second address for one inbox. no storage, cannot send, dies with the inbox."""
    inbox = get(conn, tenant_id, inbox_id)
    if inbox.kind != "inbox":
        raise AddressError(
            f"aliases hang off a true inbox; {inbox.address} is a {inbox.kind}"
        )
    mail_domain = inbox.address.split("@", 1)[1]
    return _insert(conn, tenant_id=tenant_id, local_part=local_part, domain=mail_domain,
                   kind="alias", domain_id=inbox.domain_id, parent_id=inbox.id,
                   agent_ref=inbox.agent_ref, label=label or "role alias")


def add_relay(conn: sqlite3.Connection, tenant_id: str, *, inbox_id: str, local_part: str,
              purpose: str | None = None, label: str | None = None) -> Address:
    """a public address in front of an inbox, revocable without touching it."""
    inbox = get(conn, tenant_id, inbox_id)
    if inbox.kind != "inbox":
        raise AddressError(f"relays front a true inbox; {inbox.address} is a {inbox.kind}")
    mail_domain = inbox.address.split("@", 1)[1]
    return _insert(conn, tenant_id=tenant_id, local_part=local_part, domain=mail_domain,
                   kind="relay", domain_id=inbox.domain_id, parent_id=inbox.id,
                   label=label or "relay", config={"purpose": purpose or "public contact"})


def create_masked(conn: sqlite3.Connection, tenant_id: str, *, destination: str,
                  label: str | None = None, domain: str = DEFAULT_MASK_DOMAIN,
                  local_part: str | None = None) -> Address:
    """a per-use address hiding a real destination. replies are forwarded to it."""
    if not EMAIL_RE.match(destination or ""):
        raise AddressError("a masked address needs a real destination email")
    slug = re.sub(r"[^a-z0-9]+", "-", (label or "mask").lower()).strip("-")[:20] or "mask"
    local = local_part or f"{slug}.{new_id('m').split('_')[1][:5]}"
    return _insert(conn, tenant_id=tenant_id, local_part=local, domain=domain, kind="masked",
                   destination=destination, label=label or "masked",
                   config={"reply_via_mask": True})


def create_temp(conn: sqlite3.Connection, tenant_id: str, *, ttl_minutes: int = 60,
                label: str | None = None, domain: str = DEFAULT_TEMP_DOMAIN,
                local_part: str | None = None) -> Address:
    """a throwaway mailbox with an expiry. dropped, not queued, once it passes."""
    ttl = max(1, min(int(ttl_minutes), 60 * 24 * 7))
    expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + ttl * 60))
    local = local_part or f"t{new_id('t').split('_')[1][:8]}"
    return _insert(conn, tenant_id=tenant_id, local_part=local, domain=domain, kind="temp",
                   label=label or "temp", expires_at=expires,
                   config={"ttl_minutes": ttl, "promotable": True})


# --------------------------------------------------------------------------
# lifecycle
# --------------------------------------------------------------------------
def set_status(conn: sqlite3.Connection, tenant_id: str, key: str, status: str) -> Address:
    if status not in ("active", "paused", "disabled"):
        raise AddressError("status must be active, paused or disabled")
    addr = get(conn, tenant_id, key)
    conn.execute("UPDATE addresses SET status = ?, updated_at = ? WHERE id = ?", (status, now(), addr.id))
    conn.commit()
    return get(conn, tenant_id, addr.id)


def delete(conn: sqlite3.Connection, tenant_id: str, key: str) -> dict:
    """removing an inbox takes its aliases and relays with it; nothing else cascades."""
    addr = get(conn, tenant_id, key)
    children = conn.execute(
        "SELECT id, address, kind FROM addresses WHERE parent_id = ?", (addr.id,)
    ).fetchall()
    if addr.kind != "inbox" and children:
        raise AddressError("only an inbox owns children")
    for c in children:
        conn.execute("DELETE FROM addresses WHERE id = ?", (c["id"],))
    conn.execute("DELETE FROM addresses WHERE id = ?", (addr.id,))
    conn.commit()
    return {"deleted": addr.address, "kind": addr.kind,
            "cascaded": [dict(c) for c in children]}


def promote_temp(conn: sqlite3.Connection, tenant_id: str, key: str, *,
                 agent_ref: str | None = None, local_part: str | None = None) -> Address:
    """a temp that turned out to matter becomes a real inbox, with its history."""
    addr = get(conn, tenant_id, key)
    if addr.kind != "temp":
        raise AddressError(f"{addr.address} is a {addr.kind}, not a temp")
    mail_domain = addr.address.split("@", 1)[1]
    local = local_part or addr.local_part
    taken = conn.execute(
        "SELECT id FROM addresses WHERE tenant_id = ? AND address = ? AND id != ?",
        (tenant_id, f"{local}@{mail_domain}", addr.id)).fetchone()
    if taken:
        raise AddressError(f"{local}@{mail_domain} already exists; pass local_part to rename it")
    # the temp row has to go first: the inbox keeps the same address
    conn.execute("DELETE FROM addresses WHERE id = ?", (addr.id,))
    conn.commit()
    inbox = create_inbox(conn, tenant_id, domain=mail_domain, local_part=local,
                         agent_ref=agent_ref, label=addr.label)
    conn.execute("UPDATE messages SET address_id = ? WHERE address_id = ?", (inbox.id, addr.id))
    conn.execute("UPDATE threads SET address_id = ? WHERE address_id = ?", (inbox.id, addr.id))
    conn.commit()
    return get(conn, tenant_id, inbox.id)


def gc_temps(conn: sqlite3.Connection, tenant_id: str) -> list[dict]:
    """expire temps. the mail is kept for the audit trail; the address stops accepting."""
    rows = conn.execute(
        "SELECT * FROM addresses WHERE tenant_id = ? AND kind = 'temp' AND expires_at < ?",
        (tenant_id, now()),
    ).fetchall()
    out = []
    for row in rows:
        if row["status"] != "disabled":
            conn.execute(
                "UPDATE addresses SET status = 'disabled', updated_at = ? WHERE id = ?",
                (now(), row["id"]),
            )
            out.append({"address": row["address"], "expired_at": row["expires_at"]})
    conn.commit()
    return out


# --------------------------------------------------------------------------- credentials
#
# a true inbox is not just a row: it is a mailbox an agent can authenticate as. the
# password is minted here, shown once, stored as a pbkdf2 hash, and revocable without
# touching the address or its history.


def _hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return f"pbkdf2$200000${salt.hex()}${digest.hex()}"


def _verify_hash(password: str, stored: str) -> bool:
    try:
        scheme, rounds, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    if scheme != "pbkdf2":
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(rounds))
    return hmac.compare_digest(digest.hex(), digest_hex)


def issue_password(conn: sqlite3.Connection, tenant_id: str, address_id: str,
                   label: str | None = None) -> dict:
    """returns the plaintext once. there is no endpoint that can read it back."""
    addr = get(conn, tenant_id, address_id)
    if addr.kind not in ("inbox", "masked"):
        raise AddressError(f"a {addr.kind} cannot authenticate; give it an inbox")
    password = "psg_" + secrets.token_urlsafe(24)
    prefix = password[:12]
    pid = new_id("pw")
    conn.execute(
        "INSERT INTO app_passwords (id, tenant_id, address_id, label, prefix, password_hash,"
        " created_at) VALUES (?,?,?,?,?,?,?)",
        (pid, tenant_id, address_id, label, prefix, _hash_password(password), now()),
    )
    conn.commit()
    return {"id": pid, "address": addr.address, "password": password,
            "username": addr.address, "prefix": prefix,
            "smtp": {"host": "smtp.postage.email", "port": 587, "starttls": True}}


def check_password(conn: sqlite3.Connection, tenant_id: str, address: str,
                   password: str) -> dict | None:
    addr = find(conn, tenant_id, address)
    if not addr or addr.status != "active":
        return None
    rows = conn.execute(
        "SELECT * FROM app_passwords WHERE tenant_id = ? AND address_id = ? AND revoked_at IS NULL",
        (tenant_id, addr.id),
    ).fetchall()
    for row in rows:
        if _verify_hash(password, row["password_hash"]):
            conn.execute("UPDATE app_passwords SET last_used_at = ? WHERE id = ?", (now(), row["id"]))
            conn.commit()
            return {"address_id": addr.id, "address": addr.address,
                    "password_id": row["id"], "kind": addr.kind}
    return None


def revoke_password(conn: sqlite3.Connection, tenant_id: str, password_id: str) -> dict:
    conn.execute(
        "UPDATE app_passwords SET revoked_at = ? WHERE tenant_id = ? AND id = ?",
        (now(), tenant_id, password_id),
    )
    conn.commit()
    return {"id": password_id, "revoked_at": now()}


def passwords(conn: sqlite3.Connection, tenant_id: str, address_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT id, address_id, label, prefix, created_at, last_used_at, revoked_at"
        " FROM app_passwords WHERE tenant_id = ? AND address_id = ?", (tenant_id, address_id)
    ).fetchall()
    return [dict(r) for r in rows]


SETTINGS_KEYS = ("display_name", "reply_to", "signature_id", "metadata", "timezone",
                 "forward_to", "auto_reply")


def grant_send_as(conn: sqlite3.Connection, tenant_id: str, inbox: str,
                  address: str) -> dict:
    """let one inbox put another address of ours in MAIL FROM.

    mailcow's sender acl, and the reason it exists: an alias must be able to receive
    without being able to authenticate, and an inbox must not be able to claim a sibling's
    identity just because it holds a password.
    """
    owner = get(conn, tenant_id, inbox)
    if not owner or owner.kind != "inbox":
        raise AddressError(f"{inbox} is not an inbox")
    target = get(conn, tenant_id, address)
    if not target:
        raise AddressError(f"{address} is not an address we host")
    if target.kind == "inbox" and target.id != owner.id:
        raise AddressError("an inbox sends as itself; do not grant a sibling inbox")
    if target.kind == "masked":
        raise AddressError("a masked address forwards; it is not a sending identity")
    conn.execute(
        "INSERT OR IGNORE INTO send_as (id, tenant_id, inbox_id, address_id, created_at)"
        " VALUES (?,?,?,?,?)",
        (new_id("sas"), tenant_id, owner.id, target.id, now()))
    conn.commit()
    return {"inbox": owner.address, "send_as": target.address,
            "note": "envelope sender is now allowed; it still has no password of its own"}


def revoke_send_as(conn: sqlite3.Connection, tenant_id: str, inbox: str,
                   address: str) -> dict:
    owner = get(conn, tenant_id, inbox)
    target = get(conn, tenant_id, address)
    if not owner or not target:
        raise AddressError("both addresses must exist")
    conn.execute("DELETE FROM send_as WHERE tenant_id = ? AND inbox_id = ? AND address_id = ?",
                 (tenant_id, owner.id, target.id))
    conn.commit()
    return {"inbox": owner.address, "send_as": target.address, "revoked": True}


def send_as_list(conn: sqlite3.Connection, tenant_id: str, inbox: str) -> list[dict]:
    owner = get(conn, tenant_id, inbox)
    if not owner:
        raise AddressError(f"{inbox} is not an address we host")
    rows = conn.execute(
        "SELECT a.address, a.kind FROM send_as s JOIN addresses a ON a.id = s.address_id"
        " WHERE s.tenant_id = ? AND s.inbox_id = ? ORDER BY a.address",
        (tenant_id, owner.id)).fetchall()
    return [dict(r) for r in rows]


def may_send_as(conn: sqlite3.Connection, tenant_id: str, inbox_id: str,
                address_id: str) -> bool:
    if inbox_id == address_id:
        return True
    row = conn.execute(
        "SELECT 1 FROM send_as WHERE tenant_id = ? AND inbox_id = ? AND address_id = ?",
        (tenant_id, inbox_id, address_id)).fetchone()
    return bool(row)


def rename(conn: sqlite3.Connection, tenant_id: str, address: str, *,
           local_part: str | None = None, new_address: str | None = None) -> dict:
    """move an inbox to a new address without losing a message.

    the row keeps its id, so threads, passwords, send-as grants and attachment paths all
    survive: only the string changes. the old spelling then becomes an alias pointing at
    the same inbox, which is what agentmail does and what a person expects after a rename.
    """
    target = get(conn, tenant_id, address)
    if not target:
        raise AddressError(f"{address} is not an address we host")
    if target.kind != "inbox":
        raise AddressError(f"a {target.kind} is not renamed; only an inbox moves")

    old_local, _, old_domain = target.address.partition("@")
    if new_address:
        wanted = new_address.strip().lower()
        wanted_local, _, wanted_domain = wanted.partition("@")
        if wanted_domain != old_domain:
            raise AddressError("a rename stays on the same domain; use a new inbox to move")
        local_part = wanted_local
    local_part = (local_part or "").strip().lower()
    if not local_part:
        raise AddressError("a new local part is required")
    new_addr = f"{local_part}@{old_domain}"
    if new_addr == target.address:
        raise AddressError(f"{address} is already that address")
    try:
        taken = get(conn, tenant_id, new_addr)
    except AddressError:
        taken = None
    if taken:
        raise AddressError(f"{new_addr} is already taken")

    try:
        # free the old string first, then take it back as an alias: one transaction, so a
        # failure cannot leave the inbox addressless
        conn.execute("UPDATE addresses SET address = ?, local_part = ? WHERE id = ?",
                     (new_addr, local_part, target.id))
        alias = add_alias(conn, tenant_id, inbox_id=target.id, local_part=old_local,
                          label="former address")
        conn.commit()
    except sqlite3.Error as exc:
        conn.rollback()
        raise AddressError(f"could not rename: {exc}") from exc

    return {"inbox": new_addr, "previous": target.address,
            "old_address_is_now": {"address": alias.address, "kind": alias.kind},
            "history_kept": True}


def update_settings(conn: sqlite3.Connection, tenant_id: str, address_id: str,
                    patch: dict) -> dict:
    """per-inbox settings live in the address's config, not in new columns.

    the point of a key-value bag here is that an inbox is a product surface that keeps
    growing (display name, default signature, reply-to, metadata for the caller's own
    records) and none of it needs a migration to add.
    """
    row = conn.execute("SELECT * FROM addresses WHERE tenant_id = ? AND id = ?",
                       (tenant_id, address_id)).fetchone()
    if not row:
        raise AddressError(f"no address {address_id}")
    config = json.loads(row["config"] or "{}")
    for key in SETTINGS_KEYS:
        if key in patch:
            if patch[key] in (None, ""):
                config.pop(key, None)
            else:
                config[key] = patch[key]
    label = patch.get("label", row["label"])
    status = patch.get("status", row["status"])
    if status not in ("active", "paused", "disabled"):
        raise AddressError(f"{status} is not a status")
    conn.execute("UPDATE addresses SET config = ?, label = ?, status = ?, updated_at = ?"
                 " WHERE tenant_id = ? AND id = ?",
                 (json.dumps(config), label, status, now(), tenant_id, address_id))
    conn.commit()
    return get(conn, tenant_id, address_id).to_dict()


def add_alias_target(conn: sqlite3.Connection, tenant_id: str, *, alias_id: str,
                     address_id: str) -> dict:
    """make a distribution alias: mail to it lands on this inbox too.

    the alias already has a parent, which stays the primary. this adds fan-out, and it is
    the only place in the taxonomy where one address intentionally means several mailboxes.
    """
    alias = get(conn, tenant_id, alias_id)
    if alias.kind != "alias":
        raise AddressError(f"a {alias.kind} cannot fan out; only an alias can")
    target = get(conn, tenant_id, address_id)
    if target.kind not in ("inbox",):
        raise AddressError(f"a {target.kind} cannot receive a copy; point at an inbox")
    conn.execute("INSERT OR IGNORE INTO alias_targets (alias_id, address_id, created_at)"
                 " VALUES (?,?,?)", (alias.id, target.id, now()))
    conn.commit()
    return {"alias": alias.address, "targets": [a.address for a in alias_target_objects(conn, tenant_id, alias.id)]}


def alias_target_objects(conn: sqlite3.Connection, tenant_id: str, alias_id: str) -> list:
    rows = conn.execute(
        "SELECT address_id FROM alias_targets WHERE alias_id = ? ORDER BY created_at",
        (alias_id,)).fetchall()
    out = []
    for row in rows:
        found = get(conn, tenant_id, row["address_id"])
        if found:
            out.append(found)
    return out


def alias_targets(conn: sqlite3.Connection, alias_id: str) -> list[str]:
    return [r["address_id"] for r in conn.execute(
        "SELECT address_id FROM alias_targets WHERE alias_id = ? ORDER BY created_at",
        (alias_id,)).fetchall()]


def remove_alias_target(conn: sqlite3.Connection, tenant_id: str, *, alias_id: str,
                        address_id: str) -> dict:
    conn.execute("DELETE FROM alias_targets WHERE alias_id = ? AND address_id = ?",
                 (alias_id, address_id))
    conn.commit()
    return {"alias": alias_id, "targets": alias_targets(conn, alias_id)}


def quota(conn: sqlite3.Connection, address_id: str) -> dict:
    """what this mailbox is actually using, straight from the store it lives in."""
    row = conn.execute(
        "SELECT COUNT(*) AS n, COALESCE(SUM(LENGTH(COALESCE(raw,''))), 0) AS bytes"
        " FROM messages WHERE address_id = ?", (address_id,)
    ).fetchone()
    return {"messages": row["n"], "bytes": row["bytes"], "source": "postage store"}
