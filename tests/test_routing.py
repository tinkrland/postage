"""routing precedence: exact beats catch-all, subdomain beats domain, and the
relay that received a message is the door a reply leaves through."""
import pytest

from src import addresses as addr
from src import domains as dom
from src import routing
from src.config import ensure_tenant
from src.db import connect, new_id, now


@pytest.fixture()
def env():
    conn = connect(":memory:")
    tenant_id = ensure_tenant(conn)["tenant_id"]
    domain = dom.add_domain(conn, tenant_id, name="satchelpost.dev", status="active")
    inbox = addr.create_inbox(conn, tenant_id, domain="agents.satchelpost.dev",
                              local_part="ava", agent_ref="satchel:ava-01")
    return conn, tenant_id, domain, inbox


def catch_all(conn, domain_id, *, action="forward", target="tess@example.com",
              scope="domain", subdomain=None):
    conn.execute(
        "INSERT INTO catch_alls (id, domain_id, scope, subdomain, action, target, enabled,"
        " created_at, updated_at) VALUES (?,?,?,?,?,?,1,?,?)",
        (new_id("ca"), domain_id, scope, subdomain, action, target, now(), now()))
    conn.commit()


def test_unknown_address_without_catch_all_is_rejected(env):
    conn, tenant_id, domain, inbox = env
    route = routing.resolve(conn, tenant_id, "nobody@satchelpost.dev")
    assert route.action == "reject"
    assert route.matched == "none"


def test_catch_all_catches_what_no_address_matched(env):
    conn, tenant_id, domain, inbox = env
    catch_all(conn, domain["id"])
    route = routing.resolve(conn, tenant_id, "nobody@satchelpost.dev")
    assert route.action == "forward"
    assert route.matched == "catch_all"
    assert route.deliver_to == "tess@example.com"


def test_subdomain_catch_all_wins_over_the_domain_one(env):
    conn, tenant_id, domain, inbox = env
    catch_all(conn, domain["id"], target="domain@example.com")
    catch_all(conn, domain["id"], target="agents@example.com", scope="subdomain", subdomain="agents")
    route = routing.resolve(conn, tenant_id, "random@agents.satchelpost.dev")
    assert route.deliver_to == "agents@example.com"
    other = routing.resolve(conn, tenant_id, "random@satchelpost.dev")
    assert other.deliver_to == "domain@example.com"


def test_exact_address_beats_catch_all(env):
    conn, tenant_id, domain, inbox = env
    catch_all(conn, domain["id"])
    route = routing.resolve(conn, tenant_id, inbox.address)
    assert route.matched == "inbox"
    assert route.deliver_to == inbox.id


def test_alias_resolves_to_the_inbox_behind_it(env):
    conn, tenant_id, domain, inbox = env
    alias = addr.add_alias(conn, tenant_id, inbox_id=inbox.id, local_part="research")
    route = routing.resolve(conn, tenant_id, alias.address)
    assert route.matched == "alias"
    assert route.deliver_to == inbox.id
    assert route.reply_via is None


def test_relay_resolves_to_the_inbox_but_keeps_the_reply_door(env):
    conn, tenant_id, domain, inbox = env
    relay = addr.add_relay(conn, tenant_id, inbox_id=inbox.id, local_part="hello")
    route = routing.resolve(conn, tenant_id, relay.address)
    assert route.matched == "relay"
    assert route.deliver_to == inbox.id
    assert route.reply_via == relay.address


def test_disabled_relay_drops_rather_than_falls_through(env):
    conn, tenant_id, domain, inbox = env
    catch_all(conn, domain["id"])
    relay = addr.add_relay(conn, tenant_id, inbox_id=inbox.id, local_part="hello")
    addr.set_status(conn, tenant_id, relay.id, "disabled")
    route = routing.resolve(conn, tenant_id, relay.address)
    assert route.action == "drop"
    assert "disabled" in route.reason


def test_masked_forwards_to_its_destination_and_never_to_an_inbox(env):
    conn, tenant_id, domain, inbox = env
    masked = addr.create_masked(conn, tenant_id, destination="tess@example.com", label="shop")
    route = routing.resolve(conn, tenant_id, masked.address)
    assert route.action == "forward"
    assert route.matched == "masked"
    assert route.deliver_to == "tess@example.com"
    assert route.reply_via == masked.address


def test_expired_temp_is_dropped_even_with_a_catch_all(env):
    conn, tenant_id, domain, inbox = env
    catch_all(conn, domain["id"])
    temp = addr.create_temp(conn, tenant_id, ttl_minutes=1)
    conn.execute("UPDATE addresses SET expires_at = '2000-01-01T00:00:00Z' WHERE id = ?", (temp.id,))
    conn.commit()
    route = routing.resolve(conn, tenant_id, temp.address)
    assert route.action == "drop"
    assert "expired" in route.reason


def test_catch_all_can_deliver_into_an_inbox_of_ours(env):
    conn, tenant_id, domain, inbox = env
    catch_all(conn, domain["id"], action="relay_to_inbox", target=inbox.address)
    route = routing.resolve(conn, tenant_id, "random@satchelpost.dev")
    assert route.action == "deliver"
    assert route.deliver_to == inbox.id


def test_forward_rules_are_applied_after_resolution(env):
    conn, tenant_id, domain, inbox = env
    conn.execute(
        "INSERT INTO forward_rules (id, domain_id, address_id, target_kind, target, match,"
        " enabled, created_at) VALUES (?,?,?,?,?,?,1,?)",
        (new_id("fwd"), domain["id"], inbox.id, "external_email", "owner@example.com", "{}", now()))
    conn.commit()
    route = routing.resolve(conn, tenant_id, inbox.address)
    assert route.matched == "inbox"
    assert [f["target"] for f in route.forwards] == ["owner@example.com"]


def test_every_route_explains_itself(env):
    conn, tenant_id, domain, inbox = env
    route = routing.resolve(conn, tenant_id, "nobody@satchelpost.dev")
    assert route.trace[0].startswith("recipient ")
    assert route.trace[-1] == "no catch-all"
