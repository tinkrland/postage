"""the dns scope engine refuses the writes that would break a domain."""
import pytest

from src import domains as dom
from src.config import ensure_tenant
from src.db import connect
from src.policy import DEFAULT_POLICY, authorize, classify_name, name_matches, set_policy


@pytest.fixture()
def domain():
    conn = connect(":memory:")
    tenant_id = ensure_tenant(conn)["tenant_id"]
    d = dom.add_domain(conn, tenant_id, name="satchelpost.dev", status="active")
    conn.execute("UPDATE domains SET dns_control = 1 WHERE id = ?", (d["id"],))
    conn.commit()
    d = dom.get_domain(conn, tenant_id, d["id"])
    return conn, tenant_id, d


def narrow(conn, domain_id, **patch):
    return set_policy(conn, domain_id, {"allowed_types": ["TXT"],
                                        "allowed_names": ["agents.*"],
                                        "allow_apex": False,
                                        "max_ttl": 7200, **patch})


def test_defaults_lock_the_apex(domain):
    conn, tenant_id, d = domain
    decision = authorize(DEFAULT_POLICY, d, {"name": "satchelpost.dev", "type": "TXT", "ttl": 3600})
    assert not decision.allowed and decision.code == "apex_locked"


def test_control_can_be_switched_off_entirely(domain):
    conn, tenant_id, d = domain
    d = {**d, "dns_control": 0}
    decision = authorize(DEFAULT_POLICY, d, {"name": "ava.agents.satchelpost.dev", "type": "TXT"})
    assert decision.code == "dns_control_disabled"


def test_narrowed_scope_allows_its_own_corner(domain):
    conn, tenant_id, d = domain
    policy = narrow(conn, d["id"])
    decision = authorize(policy, d, {"name": "ava.agents.satchelpost.dev", "type": "TXT",
                                     "value": "verification=abc", "ttl": 600})
    assert decision.allowed
    assert decision.normalized["name"] == "ava.agents"


def test_foreign_zone_is_refused(domain):
    conn, tenant_id, d = domain
    decision = authorize(narrow(conn, d["id"]), d, {"name": "agents.example.com", "type": "TXT"})
    assert decision.code == "out_of_zone"


def test_type_outside_the_scope_is_refused(domain):
    conn, tenant_id, d = domain
    decision = authorize(narrow(conn, d["id"]), d, {"name": "ava.agents.satchelpost.dev", "type": "A"})
    assert decision.code == "type_not_allowed"


def test_name_outside_the_scope_is_refused(domain):
    conn, tenant_id, d = domain
    decision = authorize(narrow(conn, d["id"]), d, {"name": "blog.satchelpost.dev", "type": "TXT"})
    assert decision.code == "name_not_allowed"


def test_ttl_bounds_are_enforced(domain):
    conn, tenant_id, d = domain
    policy = narrow(conn, d["id"])
    assert authorize(policy, d, {"name": "ava.agents.satchelpost.dev", "type": "TXT",
                                 "ttl": 99999}).code == "ttl_out_of_range"
    assert authorize(policy, d, {"name": "ava.agents.satchelpost.dev", "type": "TXT",
                                 "ttl": 60}).code == "ttl_out_of_range"


def test_provisioning_purposes_are_reserved(domain):
    conn, tenant_id, d = domain
    policy = narrow(conn, d["id"], allowed_types=["MX"], allowed_names=["*"])
    decision = authorize(policy, d, {"name": "ava.agents.satchelpost.dev", "type": "MX",
                                     "purpose": "mx"})
    assert decision.code == "protected_purpose"


def test_system_records_cannot_be_edited(domain):
    conn, tenant_id, d = domain
    policy = narrow(conn, d["id"], allowed_types=["MX"], allowed_names=["*"])
    existing = {"name": "agents.satchelpost.dev", "type": "MX", "ttl": 3600,
                "purpose": "custom", "source": "system"}
    decision = authorize(policy, d, {"ttl": 600}, existing=existing)
    assert decision.code == "system_record"


def test_record_cap_is_enforced(domain):
    conn, tenant_id, d = domain
    policy = narrow(conn, d["id"], max_records=2)
    decision = authorize(policy, d, {"name": "ava.agents.satchelpost.dev", "type": "TXT"},
                         record_count=2)
    assert decision.code == "record_cap"


def test_name_matching_semantics():
    assert name_matches(["*"], "anything.at.all")
    assert name_matches(["agents"], "agents")
    assert not name_matches(["agents"], "ava.agents")
    assert name_matches(["agents.*"], "ava.agents")
    assert name_matches(["agents.*"], "agents")
    assert not name_matches(["agents.*"], "blog")


def test_classify_name():
    assert classify_name("satchelpost.dev", "satchelpost.dev") == ("", "apex")
    assert classify_name("ava.agents.satchelpost.dev", "satchelpost.dev") == ("ava.agents", "subdomain")
    assert classify_name("ava", "satchelpost.dev") == ("ava", "relative label")
    assert classify_name("evil.example", "satchelpost.dev")[0] is None
