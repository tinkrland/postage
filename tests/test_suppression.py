"""the suppression list: learned from bounces, honoured before the message is built."""
from __future__ import annotations

import pytest

from src import addresses, config, delivery, domains, sending, suppression
from src.db import connect


@pytest.fixture()
def conn():
    c = connect(":memory:")
    boot = config.ensure_tenant(c)
    yield c, boot["tenant_id"]
    c.close()


def test_a_permanent_failure_is_remembered_as_a_fact_about_the_address(conn):
    c, tenant = conn
    row = {"id": "q1", "tenant_id": tenant, "attempts": 0}
    delivery._finish(c, row, delivery.Attempt(rcpt="gone@example.org", status="bounced",
                                              detail="550 5.1.1 no such user", code=550))
    rows = suppression.listing(c, tenant)
    assert [r["address"] for r in rows] == ["gone@example.org"]
    assert rows[0]["reason"] == "hard_bounce"
    assert "550" in rows[0]["detail"]


def test_a_deferral_is_not_a_suppression(conn):
    c, tenant = conn
    delivery._finish(c, {"id": "q2", "tenant_id": tenant, "attempts": 0},
                     delivery.Attempt(rcpt="slow@example.org", status="deferred",
                                      detail="451 try later", code=451))
    assert suppression.listing(c, tenant) == []


def test_a_complaint_outranks_a_bounce_and_a_bounce_cannot_downgrade_it(conn):
    c, tenant = conn
    suppression.add(c, tenant, "person@example.org", reason="hard_bounce")
    suppression.add(c, tenant, "person@example.org", reason="complaint")
    assert suppression.listing(c, tenant)[0]["reason"] == "complaint"
    suppression.add(c, tenant, "person@example.org", reason="hard_bounce")
    assert suppression.listing(c, tenant)[0]["reason"] == "complaint"


def test_sending_refuses_before_it_builds_anything(conn):
    c, tenant = conn
    domains.add_domain(c, tenant, name="example.dev")
    inbox = addresses.create_inbox(c, tenant, domain="example.dev", local_part="ava",
                                   agent_ref="a:1", subdomain="")
    suppression.add(c, tenant, "gone@example.org", reason="hard_bounce")
    with pytest.raises(suppression.SuppressedError) as caught:
        sending.send(c, tenant, sender=inbox.address, to=["gone@example.org"],
                     subject="hello", text="hi")
    assert caught.value.code == "recipient_suppressed"
    assert caught.value.addresses[0]["address"] == "gone@example.org"
    # nothing was written: no message, no send job
    assert c.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM send_jobs").fetchone()[0] == 0


def test_releasing_an_address_lets_the_next_send_through(conn):
    c, tenant = conn
    domains.add_domain(c, tenant, name="example.dev")
    inbox = addresses.create_inbox(c, tenant, domain="example.dev", local_part="ava",
                                   agent_ref="a:1", subdomain="")
    suppression.add(c, tenant, "maybe@example.org", reason="manual")
    suppression.remove(c, tenant, "maybe@example.org")
    result = sending.send(c, tenant, sender=inbox.address, to=["maybe@example.org"],
                          subject="hello", text="hi")
    assert result["send_job"]["status"] in ("queued", "scheduled", "review")


def test_an_abuse_report_suppresses_the_address_it_names(conn):
    c, tenant = conn
    domains.add_domain(c, tenant, name="example.dev")
    inbox = addresses.create_inbox(c, tenant, domain="example.dev", local_part="abuse",
                                   agent_ref="a:1", subdomain="")
    raw = (
        "From: complaints@isp.example\r\n"
        f"To: {inbox.address}\r\n"
        "Subject: Abuse report\r\n"
        "Original-Rcpt-To: <pressed-spam@example.org>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/report; report-type=feedback-report; boundary="R"\r\n'
        "\r\n--R\r\nContent-Type: text/plain\r\n\r\nthey pressed spam\r\n"
        "--R--\r\n"
    )
    sending.ingest(c, tenant, {"raw": raw}, provider="smtp", recipients=[inbox.address])
    rows = suppression.listing(c, tenant)
    assert [r["address"] for r in rows] == ["pressed-spam@example.org"]
    assert rows[0]["reason"] == "complaint"
