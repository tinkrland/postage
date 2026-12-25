"""webhooks: the delivery, the signature, the retries, and the rule about http.

the receiver here is a real http server on loopback, because the thing being tested is
the wire: the bytes posted, the signature over them, and what happens when nobody is
listening.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src import addresses as addr, domains as dom, recipes, sending, webhooks
from src.config import ensure_tenant
from src.db import connect, now


class Receiver:
    """a webhook consumer that records what it was handed."""

    def __init__(self, *, fail: bool = False):
        self.requests: list[dict] = []
        self.fail = fail
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):                       # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                outer.requests.append({
                    "path": self.path, "body": body,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                })
                code = 500 if outer.fail else 202
                self.send_response(code)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/hook"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


@pytest.fixture()
def mailbox():
    conn = connect(":memory:")
    tenant_id = ensure_tenant(conn)["tenant_id"]
    domain = dom.add_domain(conn, tenant_id, name="satchelpost.dev")
    recipes.apply(conn, tenant_id, domain, "selfhosted")
    addr.create_inbox(conn, tenant_id, domain="satchelpost.dev", local_part="ava",
                      agent_ref="satchel:ava-01")
    return {"conn": conn, "tenant_id": tenant_id}


def deliver_one(mailbox, *, subject="a question", sender="dana@example.com"):
    raw = (f"From: {sender}\r\nTo: ava@agents.satchelpost.dev\r\nSubject: {subject}\r\n"
           f"Message-ID: <{subject.replace(' ', '-')}@example.com>\r\n\r\nhello there\r\n")
    return sending.ingest(mailbox["conn"], mailbox["tenant_id"], {"raw": raw},
                          provider="smtp", recipients=["ava@agents.satchelpost.dev"])


def test_an_arriving_message_is_pushed_and_the_signature_verifies(mailbox):
    receiver = Receiver()
    try:
        endpoint = webhooks.add_endpoint(mailbox["conn"], mailbox["tenant_id"],
                                        url=receiver.url, label="agent")
        deliver_one(mailbox)

        result = webhooks.deliver_due(mailbox["conn"], mailbox["tenant_id"])
        assert result["delivered"] == 1

        assert len(receiver.requests) == 1
        posted = receiver.requests[0]
        assert posted["path"] == "/hook"
        assert posted["headers"]["x-postage-event"] == "message.received"
        assert posted["headers"]["content-type"] == "application/json"

        signature = posted["headers"]["x-postage-signature"]
        secret = webhooks.endpoint(mailbox["conn"], mailbox["tenant_id"],
                                   endpoint["id"], reveal_secret=True)["secret"]
        assert webhooks.verify(secret, posted["body"], signature), "signature must match the body"

        payload = json.loads(posted["body"])
        assert payload["event"] == "message.received"
        assert payload["data"]["subject"] == "a question"
        assert payload["data"]["from"] == "dana@example.com"
        assert payload["data"]["thread_id"]
        assert payload["data"]["trust"]["verdict"] in ("clean", "suspicious", "hostile")
    finally:
        receiver.close()


def test_a_tampered_body_fails_verification(mailbox):
    receiver = Receiver()
    try:
        endpoint = webhooks.add_endpoint(mailbox["conn"], mailbox["tenant_id"], url=receiver.url)
        deliver_one(mailbox)
        webhooks.deliver_due(mailbox["conn"], mailbox["tenant_id"])
        posted = receiver.requests[0]
        secret = webhooks.endpoint(mailbox["conn"], mailbox["tenant_id"],
                                   endpoint["id"], reveal_secret=True)["secret"]
        assert not webhooks.verify(secret, posted["body"] + b" ", posted["headers"]["x-postage-signature"])
    finally:
        receiver.close()


def test_only_subscribed_events_are_sent(mailbox):
    receiver = Receiver()
    try:
        webhooks.add_endpoint(mailbox["conn"], mailbox["tenant_id"], url=receiver.url,
                              events=["message.sent"])
        deliver_one(mailbox)
        assert webhooks.deliver_due(mailbox["conn"], mailbox["tenant_id"])["delivered"] == 0
        assert receiver.requests == []
    finally:
        receiver.close()


def test_a_failing_receiver_is_retried_with_backoff_then_given_up_on(mailbox):
    receiver = Receiver(fail=True)
    try:
        webhooks.add_endpoint(mailbox["conn"], mailbox["tenant_id"], url=receiver.url)
        deliver_one(mailbox)
        conn, tenant_id = mailbox["conn"], mailbox["tenant_id"]

        statuses = []
        for _ in range(webhooks.MAX_ATTEMPTS):
            outcome = webhooks.deliver_due(conn, tenant_id)["results"][0]
            statuses.append(outcome["status"])
            # pretend the backoff elapsed rather than sleeping through it
            conn.execute("UPDATE webhook_deliveries SET next_attempt_at = ?", (now(),))
            conn.commit()

        assert statuses[:-1] == ["pending"] * (webhooks.MAX_ATTEMPTS - 1)
        assert statuses[-1] == "dead", statuses
        row = webhooks.deliveries(conn, tenant_id)[0]
        assert row["attempts"] == webhooks.MAX_ATTEMPTS
        assert "500" in (row["last_error"] or "")
    finally:
        receiver.close()


def test_a_dead_endpoint_is_not_retried_forever(mailbox):
    receiver = Receiver()
    try:
        endpoint = webhooks.add_endpoint(mailbox["conn"], mailbox["tenant_id"], url=receiver.url)
        deliver_one(mailbox)
        webhooks.disable(mailbox["conn"], mailbox["tenant_id"], endpoint["id"])
        outcome = webhooks.deliver_due(mailbox["conn"], mailbox["tenant_id"])
        assert outcome["results"][0]["status"] == "dead"
        assert receiver.requests == []
    finally:
        receiver.close()


def test_plaintext_http_is_refused_off_loopback(mailbox):
    with pytest.raises(webhooks.WebhookError):
        webhooks.add_endpoint(mailbox["conn"], mailbox["tenant_id"],
                              url="http://mail-collector.example.com/hook")
    with pytest.raises(webhooks.WebhookError):
        webhooks.add_endpoint(mailbox["conn"], mailbox["tenant_id"], url="ftp://nope")


def test_the_secret_is_shown_once_and_the_listing_masks_it(mailbox):
    receiver = Receiver()
    try:
        created = webhooks.add_endpoint(mailbox["conn"], mailbox["tenant_id"], url=receiver.url)
        assert created["secret"].startswith("whsec_")
        listed = webhooks.list_endpoints(mailbox["conn"], mailbox["tenant_id"])[0]
        assert listed["secret"].endswith("…") and len(listed["secret"]) < len(created["secret"])
    finally:
        receiver.close()


def test_a_test_delivery_proves_the_receiver_can_verify(mailbox):
    receiver = Receiver()
    try:
        endpoint = webhooks.add_endpoint(mailbox["conn"], mailbox["tenant_id"], url=receiver.url)
        result = webhooks.send_test(mailbox["conn"], mailbox["tenant_id"], endpoint["id"])
        assert result["delivered"] and result["http_status"] == 202

        posted = receiver.requests[0]
        assert posted["headers"]["x-postage-event"] == "webhook.test"
        secret = webhooks.endpoint(mailbox["conn"], mailbox["tenant_id"],
                                   endpoint["id"], reveal_secret=True)["secret"]
        assert webhooks.verify(secret, posted["body"], posted["headers"]["x-postage-signature"])
    finally:
        receiver.close()
