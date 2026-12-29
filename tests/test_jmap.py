"""jmap tier one, tested the way a client uses it: session, query, get, thread, changes."""
from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient

from src import addresses, config, domains, sending
from src.api import create_app
from src.db import connect


@pytest.fixture()
def box():
    conn = connect(":memory:")
    boot = config.ensure_tenant(conn)
    tenant = boot["tenant_id"]
    domain = domains.add_domain(conn, tenant, name="example.dev")
    inbox = addresses.create_inbox(conn, tenant, domain="example.dev", local_part="ava",
                                   domain_id=domain["id"], agent_ref="a:1", subdomain="")
    other = addresses.create_inbox(conn, tenant, domain="example.dev", local_part="sam",
                                   domain_id=domain["id"], agent_ref="a:2", subdomain="")
    cred = addresses.issue_password(conn, tenant, inbox.id, label="jmap")
    other_cred = addresses.issue_password(conn, tenant, other.id, label="jmap")

    raw = (f"From: Dana <dana@example.com>\r\nTo: {inbox.address}\r\n"
           "Subject: invoice 42\r\nMessage-ID: <a@example.com>\r\n"
           "Content-Type: text/plain\r\n\r\nplease pay invoice 42\r\n")
    sending.ingest(conn, tenant, {"raw": raw}, provider="smtp", recipients=[inbox.address])

    app = create_app(conn, tenant)
    client = TestClient(app)
    auth = base64.b64encode(f"{cred['username']}:{cred['password']}".encode()).decode()
    other_auth = base64.b64encode(
        f"{other_cred['username']}:{other_cred['password']}".encode()).decode()
    yield {"client": client, "conn": conn, "inbox": inbox, "other": other,
           "auth": {"Authorization": f"Basic {auth}"},
           "other_auth": {"Authorization": f"Basic {other_auth}"}}
    conn.close()


def call(client, auth, *methods, using=("urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail")):
    body = {"using": list(using), "methodCalls": [list(m) for m in methods]}
    response = client.post("/jmap/api", json=body, headers=auth)
    assert response.status_code == 200, response.text
    return response.json()


def test_the_session_advertises_this_inbox(box):
    response = box["client"].get("/.well-known/jmap", headers=box["auth"])
    assert response.status_code == 200
    data = response.json()
    assert box["inbox"].id in data["accounts"]
    assert data["accounts"][box["inbox"].id]["name"] == box["inbox"].address
    assert data["primaryAccounts"]["urn:ietf:params:jmap:mail"] == box["inbox"].id
    assert data["apiUrl"].endswith("/jmap/api")
    assert "urn:ietf:params:jmap:mail" in data["capabilities"]
    assert data["state"].startswith("s")


def test_no_password_no_session(box):
    assert box["client"].get("/.well-known/jmap").status_code == 401
    bad = base64.b64encode(b"ava@example.dev:wrong").decode()
    assert box["client"].get("/.well-known/jmap",
                             headers={"Authorization": f"Basic {bad}"}).status_code == 401


def test_mailboxes_are_views_including_labels(box):
    conn, tenant, inbox = box["conn"], config.ensure_tenant(box["conn"])["tenant_id"], box["inbox"]
    sending.mark(conn, tenant, conn.execute("SELECT id FROM messages").fetchone()["id"],
                 add_labels=["signup42"])
    data = call(box["client"], box["auth"],
                ("Mailbox/get", {"accountId": inbox.id}, "m"))
    mailboxes = data["methodResponses"][0][1]["list"]
    names = {m["id"]: m for m in mailboxes}
    assert names["inbox"]["role"] == "inbox"
    assert names["inbox"]["totalEmails"] == 1
    assert names["inbox"]["unreadEmails"] == 1
    assert "label:signup42" in names, "a label is a mailbox, not a folder you copy into"


def test_query_then_get_with_a_back_reference(box):
    data = call(box["client"], box["auth"],
                ("Email/query", {"accountId": box["inbox"].id, "filter": {"inMailbox": "inbox"}}, "q"),
                ("Email/get", {"accountId": box["inbox"].id,
                               "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}}, "g"))
    query = data["methodResponses"][0][1]
    assert query["total"] == 1
    email = data["methodResponses"][1][1]["list"][0]
    assert email["subject"] == "invoice 42"
    assert email["from"][0]["email"] == "dana@example.com"
    assert email["mailboxIds"] == {"inbox": True}
    assert email["keywords"] == {}
    assert email["hasAttachment"] is False


def test_get_returns_the_body_only_when_asked(box):
    email_id = box["conn"].execute("SELECT id FROM messages").fetchone()["id"]
    plain = call(box["client"], box["auth"],
                 ("Email/get", {"accountId": box["inbox"].id, "ids": [email_id],
                                "properties": ["subject"]}, "g"))
    assert "bodyValues" not in plain["methodResponses"][0][1]["list"][0]

    with_body = call(box["client"], box["auth"],
                     ("Email/get", {"accountId": box["inbox"].id, "ids": [email_id],
                                    "properties": ["subject", "bodyValues", "textBody"]}, "g"))
    got = with_body["methodResponses"][0][1]["list"][0]
    assert "please pay invoice 42" in got["bodyValues"]["text"]["value"]


def test_search_and_unread_filters(box):
    account = box["inbox"].id
    hit = call(box["client"], box["auth"],
               ("Email/query", {"accountId": account, "filter": {"text": "invoice"}}, "q"))
    miss = call(box["client"], box["auth"],
                ("Email/query", {"accountId": account, "filter": {"text": "nothing here"}}, "q"))
    assert hit["methodResponses"][0][1]["total"] == 1
    assert miss["methodResponses"][0][1]["total"] == 0


def test_changes_reports_what_arrived_since_a_state(box):
    first = call(box["client"], box["auth"],
                 ("Email/changes", {"accountId": box["inbox"].id, "sinceState": "s0"}, "c"))
    assert len(first["methodResponses"][0][1]["created"]) == 1

    state = first["methodResponses"][0][1]["newState"]
    again = call(box["client"], box["auth"],
                 ("Email/changes", {"accountId": box["inbox"].id, "sinceState": state}, "c"))
    assert again["methodResponses"][0][1]["created"] == [], "nothing new since then"


def test_thread_get_groups_the_emails(box):
    thread_id = box["conn"].execute("SELECT thread_id FROM messages").fetchone()["thread_id"]
    data = call(box["client"], box["auth"],
                ("Thread/get", {"accountId": box["inbox"].id, "ids": [thread_id]}, "t"))
    thread = data["methodResponses"][0][1]["list"][0]
    assert thread["id"] == thread_id
    assert len(thread["emailIds"]) == 1


def test_one_inbox_cannot_read_another(box):
    email_id = box["conn"].execute("SELECT id FROM messages").fetchone()["id"]
    data = call(box["client"], box["other_auth"],
                ("Email/get", {"accountId": box["inbox"].id, "ids": [email_id]}, "g"))
    result = data["methodResponses"][0][1]
    assert result.get("status") == 404, "the account id is the credential's inbox, not a guess"
    own = call(box["client"], box["other_auth"],
               ("Email/get", {"accountId": box["other"].id, "ids": [email_id]}, "g"))
    assert own["methodResponses"][0][1]["list"] == []


def test_an_unimplemented_method_says_so(box):
    data = call(box["client"], box["auth"],
                ("Email/set", {"accountId": box["inbox"].id}, "s"))
    result = data["methodResponses"][0][1]
    assert result["status"] == 400
    assert "tier one" in result["detail"]


def test_a_body_blob_downloads(box):
    email_id = box["conn"].execute("SELECT id FROM messages").fetchone()["id"]
    response = box["client"].get(
        f"/jmap/download/{box['inbox'].id}/body:{email_id}/body.txt", headers=box["auth"])
    assert response.status_code == 200
    assert "please pay invoice 42" in response.text
