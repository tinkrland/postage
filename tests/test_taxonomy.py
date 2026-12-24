"""the taxonomy holds: each kind behaves like itself and refuses to act like another."""
import pytest

from src import addresses as addr
from src import domains as dom
from src.config import ensure_tenant
from src.db import connect


@pytest.fixture()
def env():
    conn = connect(":memory:")
    tenant_id = ensure_tenant(conn)["tenant_id"]
    domain = dom.add_domain(conn, tenant_id, name="satchelpost.dev", status="active")
    return conn, tenant_id, domain


def test_inbox_is_the_only_kind_with_storage_and_a_voice(env):
    conn, tenant_id, domain = env
    inbox = addr.create_inbox(conn, tenant_id, domain="agents.satchelpost.dev",
                              local_part="ava", agent_ref="satchel:ava-01")
    assert inbox.spec["owns_storage"] is True
    assert inbox.spec["can_send"] is True
    alias = addr.add_alias(conn, tenant_id, inbox_id=inbox.id, local_part="research")
    assert alias.spec["owns_storage"] is False
    assert alias.spec["can_send"] is False
    assert alias.parent_id == inbox.id


def test_an_alias_needs_an_inbox_and_inherits_its_domain(env):
    conn, tenant_id, domain = env
    with pytest.raises(addr.AddressError):
        addr.add_alias(conn, tenant_id, inbox_id="nope", local_part="research")
    inbox = addr.create_inbox(conn, tenant_id, domain="agents.satchelpost.dev",
                              local_part="ava", agent_ref="satchel:ava-01")
    alias = addr.add_alias(conn, tenant_id, inbox_id=inbox.id, local_part="research")
    assert alias.address == "research@agents.satchelpost.dev"


def test_an_alias_cannot_be_built_on_a_relay(env):
    conn, tenant_id, domain = env
    inbox = addr.create_inbox(conn, tenant_id, domain="satchelpost.dev", local_part="ava",
                              agent_ref="satchel:ava-01")
    relay = addr.add_relay(conn, tenant_id, inbox_id=inbox.id, local_part="hello")
    with pytest.raises(addr.AddressError):
        addr.add_alias(conn, tenant_id, inbox_id=relay.id, local_part="research")


def test_a_relay_can_be_switched_off_without_touching_the_inbox(env):
    conn, tenant_id, domain = env
    inbox = addr.create_inbox(conn, tenant_id, domain="satchelpost.dev", local_part="ava",
                              agent_ref="satchel:ava-01")
    relay = addr.add_relay(conn, tenant_id, inbox_id=inbox.id, local_part="hello")
    addr.set_status(conn, tenant_id, relay.id, "disabled")
    assert addr.get(conn, tenant_id, relay.id).status == "disabled"
    assert addr.get(conn, tenant_id, inbox.id).status == "active"
    assert addr.get(conn, tenant_id, inbox.id).address == "ava@agents.satchelpost.dev"


def test_masked_needs_a_destination_and_is_not_an_inbox(env):
    conn, tenant_id, domain = env
    with pytest.raises(addr.AddressError):
        addr.create_masked(conn, tenant_id, destination="not-an-email")
    masked = addr.create_masked(conn, tenant_id, destination="tess@example.com", label="shopping")
    assert masked.kind == "masked"
    assert masked.destination == "tess@example.com"
    assert masked.parent_id is None
    assert masked.address.endswith("@mask.postage.email")


def test_temp_expires_and_can_be_promoted_with_its_history(env):
    conn, tenant_id, domain = env
    temp = addr.create_temp(conn, tenant_id, ttl_minutes=30)
    assert temp.kind == "temp" and temp.expires_at
    conn.execute(
        "INSERT INTO messages (id, tenant_id, thread_id, address_id, direction, from_addr,"
        " created_at) VALUES ('m1', ?, 't1', ?, 'inbound', 'x@y.z', ?)",
        (tenant_id, temp.id, dom.now()))
    conn.commit()
    inbox = addr.promote_temp(conn, tenant_id, temp.id, agent_ref="satchel:ops-01")
    assert inbox.kind == "inbox"
    moved = conn.execute("SELECT address_id FROM messages WHERE id = 'm1'").fetchone()
    assert moved["address_id"] == inbox.id


def test_deleting_an_inbox_takes_its_children_only(env):
    conn, tenant_id, domain = env
    inbox = addr.create_inbox(conn, tenant_id, domain="satchelpost.dev", local_part="ava",
                              agent_ref="satchel:ava-01")
    other = addr.create_inbox(conn, tenant_id, domain="satchelpost.dev", local_part="ops",
                              agent_ref="satchel:ops-01")
    addr.add_alias(conn, tenant_id, inbox_id=inbox.id, local_part="research")
    addr.add_relay(conn, tenant_id, inbox_id=inbox.id, local_part="hello")
    result = addr.delete(conn, tenant_id, inbox.id)
    assert len(result["cascaded"]) == 2
    assert addr.get(conn, tenant_id, other.id).status == "active"


def test_one_true_inbox_per_agent(env):
    conn, tenant_id, domain = env
    addr.create_inbox(conn, tenant_id, domain="satchelpost.dev", local_part="ava",
                      agent_ref="satchel:ava-01")
    with pytest.raises(addr.AddressError):
        addr.create_inbox(conn, tenant_id, domain="satchelpost.dev", local_part="ava2",
                          agent_ref="satchel:ava-01")


def test_addresses_are_unique_across_kinds(env):
    conn, tenant_id, domain = env
    inbox = addr.create_inbox(conn, tenant_id, domain="satchelpost.dev", local_part="ava",
                              agent_ref="satchel:ava-01")
    with pytest.raises(addr.AddressError):
        addr.add_alias(conn, tenant_id, inbox_id=inbox.id, local_part="ava")
