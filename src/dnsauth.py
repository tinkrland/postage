"""dns: we are the authority.

postage serves its own zones. that is what makes scoped dns control real instead of a
policy wrapper around somebody else's api: the only writer to a zone is
`write_records`, which goes through policy.check, so "txt only, under agents.*, apex
locked" is enforced by the server that answers the query, not by a hopeful client.

it also means the records that make mail work (mx, spf, dkim, dmarc) are generated
here, next to the mail server that depends on them.
"""
from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import struct

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import dns.resolver

from . import dkimauth
from .db import new_id, now, row_to_dict

MAIL_HOST = os.environ.get("POSTAGE_MAIL_HOST", "mx.postage.email")
NS_NAMES = (
    os.environ.get("POSTAGE_NS1", "ns1.postage.email"),
    os.environ.get("POSTAGE_NS2", "ns2.postage.email"),
)
PUBLIC_IP = os.environ.get("POSTAGE_PUBLIC_IP", "203.0.113.10")
DMARC_RUA = os.environ.get("POSTAGE_DMARC_RUA", "dmarc@postage.email")
MTA_STS_MAX_AGE = os.environ.get("POSTAGE_MTA_STS_MAX_AGE", "604800")
DKIM_SELECTORS_KEPT = int(os.environ.get("POSTAGE_DKIM_SELECTORS_KEPT", "2"))

SOA_TTL = 3600
DEFAULT_TTL = 3600


# --------------------------------------------------------------------------- zone records


def _put(conn: sqlite3.Connection, domain_id: str, name: str, rtype: str, value: str,
         *, ttl: int = DEFAULT_TTL, priority: int | None = None,
         purpose: str = "custom", source: str = "system") -> None:
    existing = conn.execute(
        "SELECT id FROM dns_records WHERE domain_id = ? AND name = ? AND type = ? AND value = ?",
        (domain_id, name, rtype, value),
    ).fetchone()
    if existing:
        return
    conn.execute(
        "INSERT INTO dns_records (id, domain_id, name, type, value, ttl, priority, purpose,"
        " source, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (new_id("rr"), domain_id, name, rtype, value, ttl, priority, purpose, source, now(), now()),
    )


def ensure_zone(conn: sqlite3.Connection, domain: dict) -> dict:
    """the records a domain needs before it can receive mail, generated not typed."""
    domain_id = domain["id"]
    apex = domain["name"]
    mail_host = domain.get("mail_host") or MAIL_HOST

    _put(conn, domain_id, apex, "SOA",
         f"{NS_NAMES[0]}. hostmaster.{apex}. {domain.get('zone_serial', 1)} 3600 600 604800 300",
         purpose="system")
    for ns in NS_NAMES:
        _put(conn, domain_id, apex, "NS", f"{ns}.")
    _put(conn, domain_id, apex, "MX", f"{mail_host}.", priority=10, purpose="mx")
    _put(conn, domain_id, apex, "TXT", f"v=spf1 mx a:{mail_host} -all", purpose="spf")
    _put(conn, domain_id, f"_dmarc.{apex}", "TXT", dmarc_record(domain), purpose="dmarc")
    # mta-sts tells a sender to refuse a downgrade; tls-rpt tells us when one happens.
    # both are a txt record here and a policy file somewhere that terminates https.
    _put(conn, domain_id, f"_mta-sts.{apex}", "TXT",
         f"v=STSv1; id={domain.get('zone_serial', 1):014d}", purpose="mta-sts")
    _put(conn, domain_id, f"_smtp._tls.{apex}", "TXT",
         f"v=TLSRPTv1; rua=mailto:tlsrpt@{apex}", purpose="tls-rpt")

    key = active_key(conn, domain_id)
    if key:
        _put(conn, domain_id, f"{key['selector']}._domainkey.{apex}", "TXT",
             dkimauth.dns_record(key["public_pem"]), purpose="dkim")
    conn.commit()
    return zone_snapshot(conn, domain_id)


def dmarc_record(domain: dict) -> str:
    """the policy is a decision, not a constant. p=none first, tighten when you can read
    the reports; p=reject is only safe once spf and dkim both pass for everything you send."""
    config = domain.get("config") or {}
    if isinstance(config, str):
        try:
            config = json.loads(config)
        except Exception:
            config = {}
    policy = (config.get("dmarc_policy") or "quarantine").lower()
    if policy not in ("none", "quarantine", "reject"):
        policy = "quarantine"
    parts = [f"v=DMARC1; p={policy}", "adkim=s", "aspf=s"]
    pct = config.get("dmarc_pct")
    if pct and int(pct) < 100:
        parts.append(f"pct={int(pct)}")
    rua = config.get("dmarc_rua") or DMARC_RUA
    parts.append(f"rua=mailto:{rua}")
    if config.get("dmarc_ruf"):
        parts.append(f"ruf=mailto:{config['dmarc_ruf']}")
    return "; ".join(parts)


def set_dmarc_policy(conn: sqlite3.Connection, domain: dict, *, policy: str | None = None,
                     pct: int | None = None, rua: str | None = None) -> dict:
    config = domain.get("config") or {}
    if isinstance(config, str):
        try:
            config = json.loads(config)
        except Exception:
            config = {}
    if policy:
        if policy.lower() not in ("none", "quarantine", "reject"):
            raise ValueError("dmarc policy is none, quarantine or reject")
        config["dmarc_policy"] = policy.lower()
    if pct is not None:
        config["dmarc_pct"] = int(pct)
    if rua:
        config["dmarc_rua"] = rua
    conn.execute("UPDATE domains SET config = ?, updated_at = ? WHERE id = ?",
                 (json.dumps(config), now(), domain["id"]))
    merged = {**domain, "config": config}
    conn.execute("DELETE FROM dns_records WHERE domain_id = ? AND purpose = 'dmarc'",
                 (domain["id"],))
    _put(conn, domain["id"], f"_dmarc.{domain['name']}", "TXT", dmarc_record(merged),
         purpose="dmarc")
    bump_serial(conn, domain["id"])
    conn.commit()
    return {"record": dmarc_record(merged), "config": config}


def mta_sts_policy(domain: dict) -> dict:
    """the file that has to live at https://mta-sts.<domain>/.well-known/mta-sts.txt.

    we generate it and serve it from the api; putting it behind https is the reverse
    proxy's job, because a certificate is not something this process can obtain.
    """
    apex = domain["name"]
    mail_host = domain.get("mail_host") or MAIL_HOST
    body = "\n".join([
        "version: STSv1",
        "mode: testing" if not domain.get("mta_sts_enforce") else "mode: enforce",
        f"mx: {mail_host}",
        f"max_age: {MTA_STS_MAX_AGE}",
        "",
    ])
    return {"url": f"https://mta-sts.{apex}/.well-known/mta-sts.txt",
            "record": f"v=STSv1; id={domain.get('zone_serial', 1):014d}",
            "policy": body}


def active_key(conn: sqlite3.Connection, domain_id: str) -> dict | None:
    row = conn.execute(
        "SELECT * FROM dkim_keys WHERE domain_id = ? AND active = 1"
        " ORDER BY created_at DESC LIMIT 1", (domain_id,)
    ).fetchone()
    return row_to_dict(row)


def rotate_dkim(conn: sqlite3.Connection, domain: dict, selector: str | None = None) -> dict:
    """new key, new selector. the old one keeps verifying until it is dropped."""
    domain_id = domain["id"]
    # selectors must never be reused: a resolver caches the old key under the old name,
    # and re-issuing p2 with a different key breaks every message signed with the first.
    existing = [row["selector"] for row in conn.execute(
        "SELECT selector FROM dkim_keys WHERE domain_id = ?", (domain_id,)).fetchall()]
    highest = 0
    for name in existing:
        tail = name[1:] if name[:1] == "p" else ""
        if tail.isdigit():
            highest = max(highest, int(tail))
    selector = selector or f"p{highest + 1}"
    priv, pub = dkimauth.new_key()
    conn.execute("UPDATE dkim_keys SET active = 0 WHERE domain_id = ?", (domain_id,))
    conn.execute(
        "INSERT INTO dkim_keys (id, domain_id, selector, private_pem, public_pem, active,"
        " created_at) VALUES (?,?,?,?,?,1,?)",
        (new_id("dkim"), domain_id, selector, priv, pub, now()),
    )
    _put(conn, domain_id, f"{selector}._domainkey.{domain['name']}", "TXT",
         dkimauth.dns_record(pub), purpose="dkim")

    # the previous selectors stay published, oldest dropped first. deleting a record the
    # moment it rotates is how you invalidate mail that left the queue a minute ago.
    live = conn.execute(
        "SELECT id, selector FROM dkim_keys WHERE domain_id = ? AND selector != ?"
        " ORDER BY created_at DESC, rowid DESC", (domain_id, selector)).fetchall()
    stale = [row["id"] for row in live[DKIM_SELECTORS_KEPT - 1:]]
    for key_id in stale:
        conn.execute("DELETE FROM dkim_keys WHERE id = ?", (key_id,))
    keep = [selector] + [row["selector"] for row in live[:DKIM_SELECTORS_KEPT - 1]]
    placeholders = ",".join("?" for _ in keep)
    conn.execute(
        f"DELETE FROM dns_records WHERE domain_id = ? AND purpose = 'dkim' AND name NOT IN"
        f" ({','.join('?' for _ in keep)})",
        (domain_id, *[f"{sel}._domainkey.{domain['name']}" for sel in keep]))
    bump_serial(conn, domain_id)
    conn.commit()
    return {"selector": selector, "record": dkimauth.dns_record(pub), "published": keep}


def bump_serial(conn: sqlite3.Connection, domain_id: str) -> None:
    conn.execute(
        "UPDATE domains SET zone_serial = zone_serial + 1, updated_at = ? WHERE id = ?",
        (now(), domain_id),
    )


def records(conn: sqlite3.Connection, domain_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM dns_records WHERE domain_id = ? ORDER BY name, type", (domain_id,)
    ).fetchall()
    return [row_to_dict(r) for r in rows]


def zone_snapshot(conn: sqlite3.Connection, domain_id: str) -> dict:
    domain = row_to_dict(conn.execute("SELECT * FROM domains WHERE id = ?", (domain_id,)).fetchone())
    if not domain:
        raise KeyError(domain_id)
    return {
        "domain": domain["name"],
        "serial": domain.get("zone_serial", 1),
        "mail_host": domain.get("mail_host") or MAIL_HOST,
        "nameservers": list(NS_NAMES),
        "records": records(conn, domain_id),
    }


def zone_text(conn: sqlite3.Connection, domain_id: str) -> str:
    """bind-ish export: readable, diffable, and enough to restore a zone by hand."""
    snap = zone_snapshot(conn, domain_id)
    lines = [f"; zone {snap['domain']} serial {snap['serial']} — served by postage"]
    for r in snap["records"]:
        owner = r["name"] if r["name"] != snap["domain"] else "@"
        if r["type"] == "MX":
            lines.append(f"{owner}\t{r['ttl']}\tIN\tMX\t{r['priority']} {r['value']}")
        elif r["type"] == "TXT":
            lines.append(f'{owner}\t{r["ttl"]}\tIN\tTXT\t{_txt_strings(r["value"])}')
        else:
            lines.append(f"{owner}\t{r['ttl']}\tIN\t{r['type']}\t{r['value']}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- serving


def _txt_strings(value: str) -> str:
    """dns txt strings cap at 255 bytes, so a dkim key becomes several quoted chunks."""
    chunks, current = [], ""
    for char in value:
        if len((current + char).encode()) > 255:
            chunks.append(current)
            current = char
        else:
            current += char
    chunks.append(current)
    return " ".join(f'"{c}"' for c in chunks)


def _zone_for(conn: sqlite3.Connection, qname: str) -> dict | None:
    name = qname.rstrip(".").lower()
    for row in conn.execute("SELECT * FROM domains WHERE status IN ('registered','active','byo')"):
        domain = row_to_dict(row)
        apex = domain["name"].lower()
        if name == apex or name.endswith("." + apex):
            return domain
    return None


def _infra_answers(qname: str, qtype: int) -> list:
    """our own hostnames, so an mx record in a tenant zone points at something real."""
    name = qname.rstrip(".").lower()
    out = []
    hosts = {MAIL_HOST.lower(), *(n.lower() for n in NS_NAMES)}
    if name in hosts and qtype in (dns.rdatatype.A, dns.rdatatype.ANY):
        out.append(dns.rrset.from_text(name + ".", DEFAULT_TTL, "IN", "A", PUBLIC_IP))
    if name in hosts and qtype in (dns.rdatatype.AAAA, dns.rdatatype.ANY):
        out.append(dns.rrset.from_text(name + ".", DEFAULT_TTL, "IN", "AAAA", "2001:db8::10"))
    return out


def answer(conn: sqlite3.Connection, wire: bytes) -> bytes:
    """pure function: one query in, one response out. no sockets, so tests can call it."""
    request = dns.message.from_wire(wire)
    response = dns.message.make_response(request)
    response.flags |= dns.flags.AA

    if not request.question:
        response.set_rcode(dns.rcode.FORMERR)
        return response.to_wire()

    question = request.question[0]
    qname = question.name.to_text()
    qtype = question.rdtype

    infra = _infra_answers(qname, qtype)
    if infra:
        response.answer.extend(infra)
        return response.to_wire()

    domain = _zone_for(conn, qname)
    if not domain:
        response.set_rcode(dns.rcode.REFUSED)
        return response.to_wire()

    apex = domain["name"].lower() + "."
    rows = [r for r in records(conn, domain["id"]) if r["name"].rstrip(".").lower() == qname.rstrip(".").lower()]

    def matches(r) -> bool:
        return qtype in (dns.rdatatype.ANY, dns.rdatatype.from_text(r["type"]))

    grouped: dict[str, list] = {}
    for r in rows:
        if matches(r):
            grouped.setdefault(r["type"], []).append(r)

    for rtype, group in grouped.items():
        ttl = min(r["ttl"] for r in group)
        if rtype == "MX":
            values = [f"{r['priority'] or 10} {r['value']}" for r in group]
        elif rtype == "TXT":
            values = [_txt_strings(r["value"]) for r in group]
        elif rtype == "SOA":
            values = [r["value"] for r in group]
        elif rtype in ("NS", "CNAME"):
            values = [r["value"] for r in group]
        else:
            values = [r["value"] for r in group]
        response.answer.append(dns.rrset.from_text_list(qname, ttl, "IN", rtype, values))

    if not response.answer:
        soa = conn.execute(
            "SELECT * FROM dns_records WHERE domain_id = ? AND type = 'SOA' LIMIT 1",
            (domain["id"],),
        ).fetchone()
        response.set_rcode(dns.rcode.NOERROR if rows else dns.rcode.NXDOMAIN)
        if soa:
            response.authority.append(
                dns.rrset.from_text(apex, SOA_TTL, "IN", "SOA", soa["value"])
            )
    return response.to_wire()


class _UDP(asyncio.DatagramProtocol):
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        try:
            self.transport.sendto(answer(self.conn, data), addr)
        except Exception:
            pass


async def serve(conn: sqlite3.Connection, host: str = "0.0.0.0", port: int = 53) -> list:
    """udp and tcp, because truncation and zone transfers both exist."""
    loop = asyncio.get_running_loop()
    udp, _ = await loop.create_datagram_endpoint(
        lambda: _UDP(conn), local_addr=(host, port)
    )

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            length_raw = await reader.readexactly(2)
            (length,) = struct.unpack("!H", length_raw)
            payload = await reader.readexactly(length)
            reply = answer(conn, payload)
            writer.write(struct.pack("!H", len(reply)) + reply)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    tcp = await asyncio.start_server(handle, host, port)
    return [udp, tcp]


# --------------------------------------------------------------------------- looking outward


def _resolver(timeout: float = 4.0) -> dns.resolver.Resolver:
    r = dns.resolver.Resolver(configure=True)
    r.lifetime = timeout
    r.timeout = timeout
    return r


def resolve_mx(domain: str) -> list[str]:
    """mx hosts for a recipient domain, best first. empty list means implicit a record."""
    try:
        answers = _resolver().resolve(domain, "MX")
        hosts = sorted((int(a.preference), str(a.exchange).rstrip(".")) for a in answers)
        return [h for _, h in hosts]
    except Exception:
        return []


def lookup_txt(name: str) -> list[str]:
    try:
        return [b"".join(r.strings).decode() for r in _resolver().resolve(name, "TXT")]
    except Exception:
        return []


def verify_inbound(raw: bytes) -> dkimauth.VerifyResult:
    """dkim check against the sender's own dns, which is the only place the key lives."""
    headers, _ = dkimauth.split_message(raw)
    dkim = dkimauth.header_value(headers, "DKIM-Signature")
    if not dkim:
        return dkimauth.VerifyResult(False, "no signature")
    tags = dict(
        (k.strip(), v.strip())
        for k, _, v in (part.partition("=") for part in dkim.split(";"))
        if k.strip()
    )
    domain, selector = tags.get("d"), tags.get("s")
    if not domain or not selector:
        return dkimauth.VerifyResult(False, "unsigned tags")
    records_ = lookup_txt(f"{selector}._domainkey.{domain}")
    if not records_:
        return dkimauth.VerifyResult(False, "no key in dns", domain, selector)
    pem_body = next((r for r in records_ if "p=" in r), "")
    key = next((p.split("p=", 1)[1].strip() for p in pem_body.split(";") if p.strip().startswith("p=")), "")
    if not key:
        return dkimauth.VerifyResult(False, "empty key", domain, selector)
    pem = "-----BEGIN PUBLIC KEY-----\n" + key + "\n-----END PUBLIC KEY-----\n"
    return dkimauth.verify(raw, pem)


def spf_check(domain: str, ip: str) -> str:
    """a shallow spf answer: pass, softfail, none. not a full rfc 7208 implementation."""
    for record in lookup_txt(domain):
        if not record.startswith("v=spf1"):
            continue
        if f"a:{MAIL_HOST}" in record or " mx " in f" {record} " or record.startswith("v=spf1 mx"):
            return "pass" if ip == PUBLIC_IP else "softfail"
        if f"ip4:{ip}" in record:
            return "pass"
        if record.rstrip().endswith("-all"):
            return "fail"
    return "none"


def _ns_list(domain: dict) -> list[str]:
    """nameservers are stored as json text; a bare string iterates character by character
    and quietly reports 'not delegated', which is exactly the bug this helper prevents."""
    raw = domain.get("nameservers")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raw = [raw]
    return [str(x).rstrip(".") for x in (raw or [])]


def verify_zone(conn: sqlite3.Connection, domain: dict) -> dict:
    """what our zone says, and separately what the internet can currently see.
    keeping those apart is the whole point of a verify step: 'configured' is not
    'published', and a customer needs to know which one is failing."""
    mail_host = (domain.get("mail_host") or MAIL_HOST).rstrip(".")
    rows = records(conn, domain["id"])
    key = active_key(conn, domain["id"])

    configured = {
        "mx": any(r["type"] == "MX" and r["value"].rstrip(".") == mail_host for r in rows),
        "spf": any(r["type"] == "TXT" and r["value"].startswith("v=spf1") for r in rows),
        "dmarc": any(r["type"] == "TXT" and r["value"].startswith("v=DMARC1")
                     and r["name"].lower().rstrip(".") == f"_dmarc.{domain['name'].lower()}"
                     for r in rows),
        "dkim": bool(key) and any(
            r["purpose"] == "dkim" and r["name"].startswith(f"{key['selector']}._domainkey")
            for r in rows),
        "delegated": all(
            ns.rstrip(".") in _ns_list(domain) for ns in NS_NAMES),
    }

    published = {}
    try:
        published["mx"] = [h.rstrip(".") for h in resolve_mx(domain["name"])]
        published["spf"] = [t for t in lookup_txt(domain["name"]) if t.startswith("v=spf1")]
        published["dmarc"] = [t for t in lookup_txt(f"_dmarc.{domain['name']}") if "v=DMARC1" in t]
        published["dkim"] = bool(lookup_txt(f"{key['selector']}._domainkey.{domain['name']}")) if key else False
    except Exception:
        published["error"] = "resolver unavailable"

    return {
        "configured": configured,
        "published": published,
        "score": f"{sum(1 for v in configured.values() if v)}/{len(configured)}",
        "ok": all(configured.values()),
        "note": "configured is our zone; published is what a resolver can see right now",
    }


def inspect_auth(domain: str, rows: list[dict]) -> dict:
    """the four records that decide whether mail from this domain is believed."""
    zone = domain.lower()
    spf = next((r for r in rows if r["type"] == "TXT"
                and str(r["value"]).lower().startswith("v=spf1")), None)
    dmarc = next((r for r in rows if r["type"] == "TXT"
                  and str(r["name"]).lower().rstrip(".") == f"_dmarc.{zone}"), None)
    dkim = next((r for r in rows if r["type"] == "TXT"
                 and "_domainkey" in str(r["name"]).lower()), None)
    mx = next((r for r in rows if r["type"] == "MX"), None)
    score = sum(1 for x in (mx, spf, dkim, dmarc) if x)
    return {
        "domain": domain,
        "mx": "present" if mx else "missing",
        "spf": "present" if spf else "missing",
        "dkim": "present" if dkim else "missing",
        "dmarc": "present" if dmarc else "missing",
        "score": f"{score}/4",
        "deliverability": "ready" if score == 4 else "partial" if score >= 2 else "at_risk",
    }
