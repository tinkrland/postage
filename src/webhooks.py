"""webhooks: how an agent learns mail arrived without polling.

a webhook here is one row, one url, one secret, and a frozen payload. three decisions
worth naming:

**the payload is frozen at enqueue time.** a retry tomorrow sends what happened today,
not what the message looks like now. an agent that missed an event can act on it later
without wondering which version it is reading.

**the signature is over the exact bytes we post.** `X-Postage-Signature: sha256=<hex>`
is hmac-sha256 of the body with the endpoint's secret, so a receiver can verify before
it parses. secrets are generated here, never chosen by the caller.

**http is only for localhost.** a webhook carrying a customer's mail over plaintext is
a leak, so anything that is not loopback has to be https. `POSTAGE_WEBHOOK_ALLOW_HTTP`
exists for a private network and nothing else.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request

from .db import new_id, now, row_to_dict

EVENTS = ("message.received", "message.sent", "message.bounced")
MAX_ATTEMPTS = 6
TIMEOUT = 10
ALLOW_HTTP = os.environ.get("POSTAGE_WEBHOOK_ALLOW_HTTP") == "1"
USER_AGENT = "postage-webhook/1"


class WebhookError(ValueError):
    pass


# --------------------------------------------------------------------------- endpoints


def _check_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url or "")
    if parsed.scheme not in ("http", "https"):
        raise WebhookError("a webhook url must be http(s)")
    host = (parsed.hostname or "").lower()
    if not host:
        raise WebhookError("a webhook url needs a host")
    loopback = host in ("localhost", "127.0.0.1", "::1")
    try:
        loopback = loopback or ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    if parsed.scheme == "http" and not loopback and not ALLOW_HTTP:
        raise WebhookError("https is required for a non-loopback webhook")
    return url


def add_endpoint(conn: sqlite3.Connection, tenant_id: str, *, url: str,
                 events: list[str] | None = None, label: str | None = None,
                 secret: str | None = None, address_id: str | None = None) -> dict:
    _check_url(url)
    events = events or ["message.received"]
    unknown = [e for e in events if e not in EVENTS]
    if unknown:
        raise WebhookError(f"unknown event {unknown[0]}; choose from {', '.join(EVENTS)}")
    endpoint_id = new_id("whk")
    conn.execute(
        "INSERT INTO webhook_endpoints (id, tenant_id, url, secret, events, label, status,"
        " address_id, created_at) VALUES (?,?,?,?,?,?, 'active', ?, ?)",
        (endpoint_id, tenant_id, url, secret or f"whsec_{secrets.token_urlsafe(24)}",
         json.dumps(events), label, address_id, now()))
    conn.commit()
    return endpoint(conn, tenant_id, endpoint_id, reveal_secret=True)


def endpoint(conn: sqlite3.Connection, tenant_id: str, endpoint_id: str,
             *, reveal_secret: bool = False) -> dict:
    row = conn.execute(
        "SELECT * FROM webhook_endpoints WHERE tenant_id = ? AND id = ?",
        (tenant_id, endpoint_id)).fetchone()
    if not row:
        raise WebhookError(f"no webhook {endpoint_id}")
    data = row_to_dict(row)
    data["events"] = json.loads(data["events"] or "[]")
    if not reveal_secret:
        data["secret"] = f"{data['secret'][:10]}…"
    return data


def list_endpoints(conn: sqlite3.Connection, tenant_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM webhook_endpoints WHERE tenant_id = ? ORDER BY created_at DESC",
        (tenant_id,)).fetchall()
    out = []
    for row in rows:
        data = row_to_dict(row)
        data["events"] = json.loads(data["events"] or "[]")
        data["secret"] = f"{data['secret'][:10]}…"
        out.append(data)
    return out


def disable(conn: sqlite3.Connection, tenant_id: str, endpoint_id: str) -> dict:
    endpoint(conn, tenant_id, endpoint_id)
    conn.execute("UPDATE webhook_endpoints SET status = 'disabled', disabled_at = ?"
                 " WHERE tenant_id = ? AND id = ?", (now(), tenant_id, endpoint_id))
    conn.commit()
    return endpoint(conn, tenant_id, endpoint_id)


# --------------------------------------------------------------------------- signing


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def verify(secret: str, body: bytes, header: str | None) -> bool:
    if not header:
        return False
    return hmac.compare_digest(sign(secret, body), header.strip())


# --------------------------------------------------------------------------- enqueue


def enqueue(conn: sqlite3.Connection, tenant_id: str, event: str, payload: dict,
            *, message_id: str | None = None) -> list[dict]:
    """queue one delivery per active endpoint subscribed to this event."""
    if event not in EVENTS:
        raise WebhookError(f"unknown event {event}")
    # an endpoint registered on one inbox only hears about that inbox
    rows = conn.execute(
        "SELECT * FROM webhook_endpoints WHERE tenant_id = ? AND status = 'active'"
        " AND (address_id IS NULL OR address_id = ?)",
        (tenant_id, payload.get("address_id"))).fetchall()
    body = json.dumps({"event": event, "id": new_id("evt"), "created_at": now(),
                       "data": payload}, separators=(",", ":"))
    queued = []
    for row in rows:
        if event not in json.loads(row["events"] or "[]"):
            continue
        delivery_id = new_id("whd")
        conn.execute(
            "INSERT INTO webhook_deliveries (id, tenant_id, endpoint_id, event, message_id,"
            " payload, status, attempts, next_attempt_at, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?, 'pending', 0, ?,?,?)",
            (delivery_id, tenant_id, row["id"], event, message_id, body, now(), now(), now()))
        queued.append({"delivery_id": delivery_id, "endpoint_id": row["id"], "url": row["url"]})
    conn.commit()
    return queued


def due(conn: sqlite3.Connection, tenant_id: str, limit: int = 25) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM webhook_deliveries WHERE tenant_id = ? AND status = 'pending'"
        " AND (next_attempt_at IS NULL OR next_attempt_at <= ?)"
        " ORDER BY created_at LIMIT ?", (tenant_id, now(), limit)).fetchall()
    return [row_to_dict(r) for r in rows]


def _post(url: str, body: bytes, headers: dict) -> tuple[bool, int | None, str]:
    request = urllib.request.Request(url, data=body, method="POST")
    for key, value in headers.items():
        request.add_header(key, value)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            code = response.getcode()
            response.read(2048)
            return 200 <= code < 300, code, ""
    except urllib.error.HTTPError as exc:
        detail = exc.read(300).decode("utf-8", "replace") if hasattr(exc, "read") else ""
        return False, exc.code, f"http {exc.code} {detail}".strip()
    except Exception as exc:                     # dns, tls, timeout, refused
        return False, None, f"{type(exc).__name__}: {exc}"


def deliver_due(conn: sqlite3.Connection, tenant_id: str, limit: int = 25) -> dict:
    """walk what is due once. safe to call from cron, a worker, or after an ingest."""
    results = []
    for row in due(conn, tenant_id, limit):
        endpoint_row = conn.execute(
            "SELECT * FROM webhook_endpoints WHERE id = ?", (row["endpoint_id"],)).fetchone()
        if not endpoint_row or endpoint_row["status"] != "active":
            conn.execute("UPDATE webhook_deliveries SET status = 'dead', last_error = ?,"
                         " updated_at = ? WHERE id = ?",
                         ("endpoint disabled", now(), row["id"]))
            conn.commit()
            results.append({"delivery_id": row["id"], "status": "dead",
                            "error": "endpoint disabled"})
            continue

        body = row["payload"].encode()
        headers = {
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
            "X-Postage-Event": row["event"],
            "X-Postage-Delivery": row["id"],
            "X-Postage-Signature": sign(endpoint_row["secret"], body),
        }
        ok, code, error = _post(endpoint_row["url"], body, headers)
        attempts = row["attempts"] + 1
        if ok:
            status, next_at = "delivered", None
        elif attempts >= MAX_ATTEMPTS:
            status, next_at = "dead", None
        else:
            # 2, 4, 8, 16, 32 minutes: long enough to survive a deploy, short enough
            # that a broken receiver is obvious within the hour
            delay = min(2 ** attempts, 32) * 60
            status, next_at = "pending", time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + delay))
        conn.execute(
            "UPDATE webhook_deliveries SET status = ?, attempts = ?, next_attempt_at = ?,"
            " last_error = ?, last_status = ?, updated_at = ? WHERE id = ?",
            (status, attempts, next_at, error or None, code, now(), row["id"]))
        conn.commit()
        results.append({"delivery_id": row["id"], "endpoint_id": row["endpoint_id"],
                        "status": status, "attempts": attempts, "http_status": code,
                        "error": error or None})
    return {"delivered": sum(1 for r in results if r["status"] == "delivered"),
            "pending": sum(1 for r in results if r["status"] == "pending"),
            "dead": sum(1 for r in results if r["status"] == "dead"),
            "results": results}


def deliveries(conn: sqlite3.Connection, tenant_id: str, *,
               endpoint_id: str | None = None, limit: int = 50) -> list[dict]:
    sql = ("SELECT id, endpoint_id, event, message_id, status, attempts, last_error,"
           " last_status, next_attempt_at, created_at, updated_at"
           " FROM webhook_deliveries WHERE tenant_id = ?")
    params: list = [tenant_id]
    if endpoint_id:
        sql += " AND endpoint_id = ?"
        params.append(endpoint_id)
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    return [row_to_dict(r) for r in conn.execute(sql, params).fetchall()]


def send_test(conn: sqlite3.Connection, tenant_id: str, endpoint_id: str) -> dict:
    """one delivery, right now, so a receiver can prove it verifies signatures."""
    target = endpoint(conn, tenant_id, endpoint_id, reveal_secret=True)
    body = json.dumps({"event": "webhook.test", "id": new_id("evt"), "created_at": now(),
                       "data": {"endpoint_id": endpoint_id}}, separators=(",", ":")).encode()
    headers = {
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
        "X-Postage-Event": "webhook.test",
        "X-Postage-Delivery": new_id("whd"),
        "X-Postage-Signature": sign(target["secret"], body),
    }
    ok, code, error = _post(target["url"], body, headers)
    return {"url": target["url"], "delivered": ok, "http_status": code, "error": error or None,
            "signature_header": headers["X-Postage-Signature"]}
