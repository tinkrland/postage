"""the http surface: three apis, one process.

    /v1/domain-api   buying, renewing, attaching a domain. never writes dns.
    /v1/dns-api      records and the scope that limits them. separate key.
    /v1/mail-api     addresses, forwarding, signatures, sending, inbound.

keeping domain and dns apart is the whole point: a provisioning worker that can
add a TXT record should not be able to buy a domain, and a key that can buy a
domain should not be able to wipe MX.
"""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from . import (addresses as addr, attachment_text, attachments, drafts, events, jmap,
               links, sending, suppression, webhooks)
from . import domains as dom
from . import recipes, routing, sending
from .config import SURFACES, hash_key, ingest_secret, key_surface
from .db import audit, connect, jloads, new_id, now
from . import delivery, dnsauth
from .policy import authorize, get_policy, set_policy
from .registrar import for_registrar, handoff_task


class DomainIn(BaseModel):
    """request body for POST /v1/domain-api/domains (module level: fastapi needs
    the class resolvable in module globals)."""
    name: str
    action: str = "register"          # register | attach
    registrar: str = "spaceship"
    dns_provider: str | None = None
    mode: str = "managed"
    agent_subdomain: str = "agents"
    years: int = 1
    auto_renew: bool = False
    privacy: str = "high"


def create_app(conn: sqlite3.Connection, tenant_id: str) -> FastAPI:
    app = FastAPI(title="postage", version="0.1.0",
                  description="email infrastructure for agents: domains, dns scope, and a taxonomy of addresses")

    # ------------------------------------------------------------------ auth
    def auth(surface: str, scope: str, authorization: str | None, x_api_key: str | None) -> dict:
        raw = (authorization[7:].strip() if authorization and authorization.startswith("Bearer ")
               else x_api_key)
        if not raw:
            raise HTTPException(401, "missing api key")
        row = conn.execute("SELECT * FROM api_keys WHERE key_hash = ?", (hash_key(raw),)).fetchone()
        if not row:
            raise HTTPException(401, "api key not recognised")
        if row["revoked_at"]:
            raise HTTPException(401, "api key revoked")
        if row["surface"] != surface:
            raise HTTPException(403, {
                "code": "wrong_surface",
                "message": f"this key is for {row['surface']}, not {surface}",
                "hint": "domain registration and dns management are separate apis on purpose",
            })
        scopes = (row["scopes"] or "").split(",")
        if scope not in scopes:
            raise HTTPException(403, {"code": "missing_scope", "message": f"key lacks {scope}",
                                      "granted": scopes})
        return {"tenant_id": row["tenant_id"], "surface": surface, "scopes": scopes,
                "actor": f"{surface}:{row['id']}"}

    def surface_auth(surface: str, scope: str):
        def dependency(request: Request,
                       authorization: str | None = Header(default=None),
                       x_api_key: str | None = Header(default=None)) -> dict:
            return auth(surface, scope, authorization, x_api_key)
        return dependency

    def fail(exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=400, content={"error": {"code": "invalid_request",
                                                                "message": str(exc)}})

    # ---------------------------------------------------------------- meta
    @app.get("/healthz")
    def healthz():
        return {"ok": True, "service": "postage", "at": now()}

    @app.get("/v1/kinds")
    def kinds():
        """the taxonomy, so a client never has to guess what an address kind means."""
        return {"kinds": addr.KINDS}

    # ------------------------------------------------------------ domain api
    @app.post("/v1/domain-api/search")
    def domain_search(body: dict, key: dict = Depends(surface_auth("domain_api", "domains:read"))):
        names = [str(n).lower().strip() for n in body.get("names", []) if n]
        if not names:
            raise HTTPException(400, "provide names[]")
        cred = _credential(conn, key["tenant_id"], body.get("registrar", "spaceship"))
        adapter = for_registrar(body.get("registrar", "spaceship"), cred)
        return {"registrar": adapter.kind, "mode": "live" if adapter.live else "simulate",
                "results": adapter.check(names[:50])}

    @app.post("/v1/domain-api/domains", status_code=201)
    def domain_create(body: DomainIn, key: dict = Depends(surface_auth("domain_api", "domains:register"))):
        try:
            domain = dom.add_domain(conn, key["tenant_id"], name=body.name,
                                    registrar=body.registrar, dns_provider=body.dns_provider,
                                    mode=body.mode, agent_subdomain=body.agent_subdomain,
                                    auto_renew=body.auto_renew, privacy=body.privacy,
                                    status="active" if body.action == "attach" else "pending")
        except dom.DomainError as exc:
            raise HTTPException(409, str(exc)) from exc

        result: dict[str, Any] = {"domain": dom.serialize(conn, domain)}
        if body.action == "register":
            cred = _credential(conn, key["tenant_id"], body.registrar)
            adapter = for_registrar(body.registrar, cred)
            registration = adapter.register(body.name, years=body.years, auto_renew=body.auto_renew,
                                            privacy=body.privacy)
            if registration.get("mode") == "simulate":
                dom.mark_registered(conn, domain["id"], years=body.years)
            elif registration.get("mode") == "browser_handoff":
                conn.execute("UPDATE domains SET status = 'awaiting_handoff', updated_at = ? WHERE id = ?",
                             (now(), domain["id"]))
                conn.commit()
                result["handoff"] = handoff_task(body.name, body.years)
            result["registration"] = registration
        audit(conn, key["tenant_id"], f"domain.{body.action}", actor=key["actor"],
              surface="domain_api", target=body.name, detail={"registrar": body.registrar})
        result["domain"] = dom.serialize(conn, dom.get_domain(conn, key["tenant_id"], domain["id"]))
        result["next"] = ["provision it: POST /v1/domain-api/domains/{id}/provisioning/managed"]
        return result

    @app.get("/v1/domain-api/domains")
    def domain_list(key: dict = Depends(surface_auth("domain_api", "domains:read"))):
        rows = conn.execute("SELECT * FROM domains WHERE tenant_id = ? ORDER BY created_at DESC",
                            (key["tenant_id"],)).fetchall()
        return {"domains": [dom.serialize(conn, dict(r)) for r in rows], "count": len(rows)}

    @app.get("/v1/domain-api/domains/{key_or_id}")
    def domain_get(key_or_id: str, key: dict = Depends(surface_auth("domain_api", "domains:read"))):
        try:
            domain = dom.get_domain(conn, key["tenant_id"], key_or_id)
        except dom.DomainError as exc:
            raise HTTPException(404, str(exc)) from exc
        return {"domain": dom.serialize(conn, domain),
                "records": dom.records(conn, domain["id"])}

    @app.post("/v1/domain-api/domains/{key_or_id}/renew")
    def domain_renew(key_or_id: str, body: dict,
                     key: dict = Depends(surface_auth("domain_api", "domains:write"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        adapter = for_registrar(domain["registrar"], _credential(conn, key["tenant_id"], domain["registrar"]))
        return {"renewal": adapter.renew(domain["name"], int(body.get("years", 1)))}

    @app.post("/v1/domain-api/domains/{key_or_id}/nameservers")
    def domain_nameservers(key_or_id: str, body: dict,
                           key: dict = Depends(surface_auth("domain_api", "domains:write"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        hosts = body.get("hosts") or []
        if len(hosts) < 2:
            raise HTTPException(400, "at least two nameserver hosts are required")
        adapter = for_registrar(domain["registrar"], _credential(conn, key["tenant_id"], domain["registrar"]))
        result = adapter.set_nameservers(domain["name"], hosts)
        conn.execute("UPDATE domains SET nameservers = ?, updated_at = ? WHERE id = ?",
                     (json.dumps(hosts), now(), domain["id"]))
        conn.commit()
        return {"domain": domain["name"], "nameservers": hosts, "provider": result}

    @app.post("/v1/domain-api/domains/{key_or_id}/handoff")
    def domain_handoff(key_or_id: str, body: dict,
                       key: dict = Depends(surface_auth("domain_api", "domains:write"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        conn.execute("UPDATE domains SET status = 'awaiting_handoff', updated_at = ? WHERE id = ?",
                     (now(), domain["id"]))
        conn.commit()
        return {"reason": "the registrar api cannot finish this one: premium name, unsupported tld, or no api key",
                "task": handoff_task(domain["name"], int(body.get("years", 1)))}

    @app.post("/v1/domain-api/domains/{key_or_id}/handoff/complete")
    def domain_handoff_complete(key_or_id: str, body: dict,
                                key: dict = Depends(surface_auth("domain_api", "domains:write"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        fresh = dom.mark_registered(conn, domain["id"], nameservers=body.get("nameservers") or [],
                                    years=int(body.get("years", 1)))
        return {"domain": dom.serialize(conn, fresh)}

    @app.get("/v1/domain-api/domains/{key_or_id}/provisioning/{recipe}")
    def provisioning_plan(key_or_id: str, recipe: str, google_user: str | None = None,
                          target: str | None = None,
                          key: dict = Depends(surface_auth("domain_api", "domains:read"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        try:
            return recipes.plan(conn, domain, recipe, google_user=google_user, target=target)
        except recipes.RecipeError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.post("/v1/domain-api/domains/{key_or_id}/provisioning/{recipe}")
    def provisioning_apply(key_or_id: str, recipe: str, body: dict | None = None,
                           key: dict = Depends(surface_auth("domain_api", "domains:write"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        try:
            result = recipes.apply(conn, key["tenant_id"], domain, recipe, **(body or {}))
        except recipes.RecipeError as exc:
            raise HTTPException(400, str(exc)) from exc
        audit(conn, key["tenant_id"], f"provisioning.{recipe}", actor=key["actor"],
              surface="domain_api", target=domain["name"])
        return result

    # --------------------------------------------------------------- dns api
    @app.get("/v1/dns-api/domains/{key_or_id}/records")
    def dns_records(key_or_id: str, key: dict = Depends(surface_auth("dns_api", "dns:read"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        return {"domain": domain["name"], "authority": "postage",
                "nameservers": list(dnsauth.NS_NAMES),
                "mail_host": domain.get("mail_host") or dnsauth.MAIL_HOST,
                "serial": domain.get("zone_serial", 1),
                "records": dom.records(conn, domain["id"]),
                "policy": get_policy(conn, domain["id"])}

    @app.post("/v1/dns-api/domains/{key_or_id}/records", status_code=201)
    def dns_write(key_or_id: str, body: dict,
                  key: dict = Depends(surface_auth("dns_api", "dns:write"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        policy = get_policy(conn, domain["id"])
        incoming = body.get("records") or [body]
        count = conn.execute("SELECT COUNT(*) AS n FROM dns_records WHERE domain_id = ?",
                             (domain["id"],)).fetchone()["n"]

        decisions = []
        for i, raw in enumerate(incoming):
            record = {"name": raw.get("name") or domain["name"],
                      "type": str(raw.get("type", "")).upper(),
                      "value": raw.get("value") or raw.get("content"),
                      "ttl": int(raw.get("ttl", 3600)),
                      "purpose": raw.get("purpose", "custom")}
            if not record["type"] or record["value"] in (None, ""):
                raise HTTPException(400, f"records[{i}] needs a type and a value")
            existing = conn.execute(
                "SELECT * FROM dns_records WHERE domain_id = ? AND name = ? AND type = ?",
                (domain["id"], record["name"], record["type"])).fetchone()
            decision = authorize(policy, domain, record,
                                 existing=dict(existing) if existing else None,
                                 record_count=count + i)
            if not decision.allowed:
                raise HTTPException(403, {"code": decision.code, "message": decision.reason,
                                          "index": i, "record": record, **decision.detail})
            decisions.append(record)

        # we are the authority: writing the record *is* publishing it. no second hop.
        written = []
        for record in decisions:
            stored = dom.write_records(conn, domain, [{**record, "source": "api"}])[0]
            written.append({"record": stored})
        dnsauth.bump_serial(conn, domain["id"])
        conn.commit()

        audit(conn, key["tenant_id"], "dns.records.create", actor=key["actor"], surface="dns_api",
              target=domain["name"], detail={"count": len(written)})
        fresh = _domain_or_404(conn, key["tenant_id"], domain["id"])
        return {"domain": domain["name"], "written": written,
                "serial": fresh["zone_serial"], "authority": "postage",
                "health": dom.refresh_health(conn, fresh)}

    @app.delete("/v1/dns-api/domains/{key_or_id}/records/{record_id}")
    def dns_delete(key_or_id: str, record_id: str,
                   key: dict = Depends(surface_auth("dns_api", "dns:write"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        row = conn.execute("SELECT * FROM dns_records WHERE id = ? AND domain_id = ?",
                           (record_id, domain["id"])).fetchone()
        if not row:
            raise HTTPException(404, "no such record")
        decision = authorize(get_policy(conn, domain["id"]), domain, {}, existing=dict(row))
        if not decision.allowed:
            raise HTTPException(403, {"code": decision.code, "message": decision.reason})
        conn.execute("DELETE FROM dns_records WHERE id = ?", (record_id,))
        dnsauth.bump_serial(conn, domain["id"])
        conn.commit()
        return {"deleted": record_id, "authority": "postage"}

    @app.get("/v1/dns-api/domains/{key_or_id}/access")
    def dns_access(key_or_id: str, key: dict = Depends(surface_auth("dns_api", "dns:read"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        return {"domain": domain["name"], "dns_control": bool(domain["dns_control"]),
                "policy": get_policy(conn, domain["id"])}

    @app.put("/v1/dns-api/domains/{key_or_id}/access")
    def dns_access_update(key_or_id: str, body: dict,
                          key: dict = Depends(surface_auth("dns_api", "dns:policy"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        if "dns_control" in body:
            conn.execute("UPDATE domains SET dns_control = ?, updated_at = ? WHERE id = ?",
                         (1 if body["dns_control"] else 0, now(), domain["id"]))
            conn.commit()
        try:
            policy = set_policy(conn, domain["id"], {k: body[k] for k in
                                ("allowed_types", "allowed_names", "allow_apex", "min_ttl",
                                 "max_ttl", "max_records") if k in body})
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        audit(conn, key["tenant_id"], "dns.policy.update", actor=key["actor"], surface="dns_api",
              target=domain["name"], detail=body)
        fresh = _domain_or_404(conn, key["tenant_id"], domain["id"])
        return {"domain": domain["name"], "dns_control": bool(fresh["dns_control"]), "policy": policy,
                "note": "a scoped key can only touch the names and types listed here; apex and provisioning records stay locked"}

    @app.post("/v1/dns-api/domains/{key_or_id}/access/check")
    def dns_access_check(key_or_id: str, body: dict,
                         key: dict = Depends(surface_auth("dns_api", "dns:read"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        record = {"name": body.get("name") or domain["name"],
                  "type": str(body.get("type", "TXT")).upper(),
                  "ttl": int(body.get("ttl", 3600)),
                  "purpose": body.get("purpose", "custom")}
        count = conn.execute("SELECT COUNT(*) AS n FROM dns_records WHERE domain_id = ?",
                             (domain["id"],)).fetchone()["n"]
        decision = authorize(get_policy(conn, domain["id"]), domain, record, record_count=count)
        return {"dry_run": True, **decision.to_dict()}

    @app.post("/v1/dns-api/domains/{key_or_id}/verify")
    def dns_verify(key_or_id: str, key: dict = Depends(surface_auth("dns_api", "dns:read"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        report = dnsauth.verify_zone(conn, domain)
        dom.refresh_health(conn, domain)
        return {"domain": domain["name"], "verification": report, "authority": "postage"}

    @app.post("/v1/dns-api/domains/{key_or_id}/sync")
    def dns_sync(key_or_id: str, key: dict = Depends(surface_auth("dns_api", "dns:policy"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        if not dnsauth.active_key(conn, domain["id"]):
            dnsauth.rotate_dkim(conn, domain)
        snapshot = dnsauth.ensure_zone(conn, domain)
        return {"domain": domain["name"], "synced": True, "zone": snapshot}

    @app.get("/v1/dns-api/domains/{key_or_id}/zone")
    def dns_zone(key_or_id: str, key: dict = Depends(surface_auth("dns_api", "dns:read"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        return {"domain": domain["name"], "zone": dnsauth.zone_snapshot(conn, domain["id"]),
                "text": dnsauth.zone_text(conn, domain["id"])}

    @app.post("/v1/dns-api/domains/{key_or_id}/dkim/rotate")
    def dns_dkim_rotate(key_or_id: str, body: dict | None = None,
                        key: dict = Depends(surface_auth("dns_api", "dns:policy"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        result = dnsauth.rotate_dkim(conn, domain, selector=(body or {}).get("selector"))
        audit(conn, key["tenant_id"], "dns.dkim.rotate", actor=key["actor"], surface="dns_api",
              target=domain["name"], detail={"selector": result["selector"]})
        return {"domain": domain["name"], **result,
                "note": "the previous selector keeps verifying until you drop its record"}

    # -------------------------------------------------------------- mail api
    @app.get("/v1/mail-api/identity/{agent_ref}")
    def identity(agent_ref: str, key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        owned = [a for a in addr.list_addresses(conn, key["tenant_id"]) if a.agent_ref == agent_ref]
        inboxes = [a for a in owned if a.kind == "inbox"]
        domains = conn.execute("SELECT * FROM domains WHERE tenant_id = ?",
                               (key["tenant_id"],)).fetchall()
        sigs = conn.execute("SELECT * FROM signatures WHERE tenant_id = ? AND (agent_ref = ? OR agent_ref IS NULL)",
                            (key["tenant_id"], agent_ref)).fetchall()
        return {
            "agent_ref": agent_ref,
            "primary_address": inboxes[0].address if inboxes else None,
            "addresses": [a.to_dict() for a in owned],
            "domains": [dom.serialize(conn, dict(d)) for d in domains],
            "signatures": [{k: s[k] for k in ("id", "name", "is_default", "white_label")} for s in sigs],
            "provisioning": ({"state": "connected", "since": inboxes[0].created_at} if inboxes
                             else {"state": "not_connected",
                                   "next": "attach a domain, then POST /v1/mail-api/inboxes"}),
        }

    @app.post("/v1/mail-api/inboxes", status_code=201)
    def inbox_create(body: dict, key: dict = Depends(surface_auth("mail_api", "mail:provision"))):
        domain = _domain_or_404(conn, key["tenant_id"], body["domain"])
        mail_domain = (f"{domain['agent_subdomain']}.{domain['name']}"
                       if domain["agent_subdomain"] and not body.get("use_apex") else domain["name"])
        local = body.get("local_part") or addr.suggest_local_part(
            conn, key["tenant_id"], body["agent_ref"], mail_domain)
        try:
            inbox = addr.create_inbox(conn, key["tenant_id"], domain=mail_domain, local_part=local,
                                      agent_ref=body["agent_ref"], label=body.get("label"),
                                      domain_id=domain["id"])
        except (addr.AddressError, KeyError) as exc:
            raise HTTPException(400, str(exc)) from exc
        audit(conn, key["tenant_id"], "inbox.create", actor=key["actor"], surface="mail_api",
              target=inbox.address, detail={"agent_ref": body["agent_ref"]})
        return {"inbox": inbox.to_dict(),
                "inbound": ("catch-all forwards to the owner mailbox and is filed here"
                            if domain["mode"] == "forward_only"
                            else f"MX on {domain['name']} accepts mail for {inbox.address}")}

    @app.get("/v1/mail-api/inboxes")
    def inbox_list(key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        rows = addr.list_addresses(conn, key["tenant_id"], "inbox")
        return {"inboxes": [a.to_dict() for a in rows], "count": len(rows)}

    @app.get("/v1/mail-api/addresses")
    def address_list(kind: str | None = None, key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        try:
            rows = addr.list_addresses(conn, key["tenant_id"], kind)
        except addr.AddressError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"addresses": [a.to_dict() for a in rows], "count": len(rows)}

    @app.get("/v1/mail-api/addresses/{address_id}")
    def address_get(address_id: str, key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        try:
            address = addr.get(conn, key["tenant_id"], address_id)
        except addr.AddressError as exc:
            raise HTTPException(404, str(exc)) from exc
        return {"address": address.to_dict(),
                "recent_messages": sending.messages(conn, key["tenant_id"], address_id=address.id, limit=25)}

    @app.post("/v1/mail-api/aliases", status_code=201)
    def alias_create(body: dict, key: dict = Depends(surface_auth("mail_api", "mail:provision"))):
        try:
            alias = addr.add_alias(conn, key["tenant_id"], inbox_id=body["inbox_id"],
                                   local_part=body["local_part"], label=body.get("label"))
        except (addr.AddressError, KeyError) as exc:
            raise HTTPException(400, str(exc)) from exc
        inbox = addr.get(conn, key["tenant_id"], alias.parent_id)
        return {"alias": alias.to_dict(), "delivers_to": inbox.address,
                "note": "an alias has no storage and cannot send"}

    @app.post("/v1/mail-api/relays", status_code=201)
    def relay_create(body: dict, key: dict = Depends(surface_auth("mail_api", "mail:provision"))):
        try:
            relay = addr.add_relay(conn, key["tenant_id"], inbox_id=body["inbox_id"],
                                   local_part=body["local_part"], purpose=body.get("purpose"),
                                   label=body.get("label"))
        except (addr.AddressError, KeyError) as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"relay": relay.to_dict(),
                "note": "switch this off later and the inbox keeps its address and history"}

    @app.patch("/v1/mail-api/addresses/{address_id}/status")
    def address_status(address_id: str, body: dict,
                       key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            address = addr.set_status(conn, key["tenant_id"], address_id, body["status"])
        except (addr.AddressError, KeyError) as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"address": address.to_dict()}

    @app.post("/v1/mail-api/masked", status_code=201)
    def masked_create(body: dict, key: dict = Depends(surface_auth("mail_api", "mail:provision"))):
        try:
            masked = addr.create_masked(conn, key["tenant_id"], destination=body["destination"],
                                        label=body.get("label"), domain=body.get("domain") or addr.DEFAULT_MASK_DOMAIN)
        except (addr.AddressError, KeyError) as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"masked": masked.to_dict(),
                "behaviour": "replies leave through the mask, so the destination is never exposed"}

    @app.post("/v1/mail-api/tempmail", status_code=201)
    def temp_create(body: dict, key: dict = Depends(surface_auth("mail_api", "mail:provision"))):
        temp = addr.create_temp(conn, key["tenant_id"], ttl_minutes=int(body.get("ttl_minutes", 60)),
                                label=body.get("label"), domain=body.get("domain") or addr.DEFAULT_TEMP_DOMAIN)
        return {"temp": temp.to_dict(),
                "note": "mail to an expired temp is dropped, not queued; promote it if it turns out to matter"}

    @app.post("/v1/mail-api/tempmail/{address_id}/promote", status_code=201)
    def temp_promote(address_id: str, body: dict,
                     key: dict = Depends(surface_auth("mail_api", "mail:provision"))):
        try:
            inbox = addr.promote_temp(conn, key["tenant_id"], address_id,
                                      agent_ref=body.get("agent_ref"), local_part=body.get("local_part"))
        except addr.AddressError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"inbox": inbox.to_dict(), "history": "messages and threads moved with it"}

    @app.post("/v1/mail-api/forwarding/rules", status_code=201)
    def forward_create(body: dict, key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        domain = None
        if body.get("address_id"):
            address = addr.get(conn, key["tenant_id"], body["address_id"])
            domain = conn.execute("SELECT * FROM domains WHERE id = ?",
                                  (address.domain_id,)).fetchone() if address.domain_id else None
        elif body.get("domain"):
            domain = _domain_or_404(conn, key["tenant_id"], body["domain"])
        if not domain:
            raise HTTPException(400, "provide address_id or domain")
        rid = new_id("fwd")
        conn.execute(
            "INSERT INTO forward_rules (id, domain_id, address_id, target_kind, target, match, enabled, created_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (rid, domain["id"], body.get("address_id"), body.get("target_kind", "external_email"),
             body["target"], json.dumps(body.get("match", {})), 1 if body.get("enabled", True) else 0, now()))
        conn.commit()
        return {"rule": dict(conn.execute("SELECT * FROM forward_rules WHERE id = ?", (rid,)).fetchone())}

    @app.post("/v1/mail-api/domains/{key_or_id}/catch-all")
    def catch_all_set(key_or_id: str, body: dict,
                      key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        action = body.get("action", "forward")
        if action not in ("forward", "relay_to_inbox", "temp", "drop"):
            raise HTTPException(400, "action must be forward, relay_to_inbox, temp or drop")
        if action != "drop" and not body.get("target"):
            raise HTTPException(400, "target is required unless the action is drop")
        scope = body.get("scope", "domain")
        subdomain = body.get("subdomain")
        if scope == "subdomain" and not subdomain:
            raise HTTPException(400, "a subdomain catch-all needs a subdomain")
        existing = conn.execute(
            "SELECT id FROM catch_alls WHERE domain_id = ? AND scope = ? AND COALESCE(subdomain,'') = ?",
            (domain["id"], scope, subdomain or "")).fetchone()
        ts = now()
        if existing:
            conn.execute("UPDATE catch_alls SET action = ?, target = ?, enabled = ?, updated_at = ?"
                         " WHERE id = ?", (action, body.get("target"), 1 if body.get("enabled", True) else 0,
                                           ts, existing["id"]))
            cid = existing["id"]
        else:
            cid = new_id("ca")
            conn.execute(
                "INSERT INTO catch_alls (id, domain_id, scope, subdomain, action, target, enabled,"
                " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (cid, domain["id"], scope, subdomain, action, body.get("target"),
                 1 if body.get("enabled", True) else 0, ts, ts))
        conn.commit()
        audit(conn, key["tenant_id"], "catch_all.set", actor=key["actor"], surface="mail_api",
              target=domain["name"], detail={"action": action, "scope": scope})
        return {"catch_all": dict(conn.execute("SELECT * FROM catch_alls WHERE id = ?", (cid,)).fetchone()),
                "note": "a catch-all is domain policy for mail that matched nothing; it is not an address"}

    @app.get("/v1/mail-api/domains/{key_or_id}/catch-all")
    def catch_all_list(key_or_id: str, key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        rows = conn.execute("SELECT * FROM catch_alls WHERE domain_id = ?", (domain["id"],)).fetchall()
        return {"domain": domain["name"], "catch_alls": [dict(r) for r in rows]}

    @app.delete("/v1/mail-api/domains/{key_or_id}/catch-all")
    def catch_all_delete(key_or_id: str, key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        domain = _domain_or_404(conn, key["tenant_id"], key_or_id)
        conn.execute("DELETE FROM catch_alls WHERE domain_id = ?", (domain["id"],))
        conn.commit()
        return {"domain": domain["name"], "catch_alls": [], "note": "unmatched mail is now rejected, not forwarded"}

    @app.post("/v1/mail-api/route")
    def route_check(body: dict, key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        """dry-run: explain where mail to this address would go, and why."""
        return routing.resolve(conn, key["tenant_id"], body["address"]).to_dict()

    @app.post("/v1/mail-api/signatures", status_code=201)
    def signature_create(body: dict, key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            sig = sending.add_signature(conn, key["tenant_id"], name=body.get("name", "default"),
                                        html=body.get("html", ""), text=body.get("text"),
                                        agent_ref=body.get("agent_ref"),
                                        is_default=bool(body.get("is_default")),
                                        white_label=body.get("white_label", True))
        except sending.SendError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"signature": sig}

    @app.get("/v1/mail-api/signatures")
    def signature_list(key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        rows = conn.execute("SELECT * FROM signatures WHERE tenant_id = ?", (key["tenant_id"],)).fetchall()
        return {"signatures": [dict(r) for r in rows]}

    @app.post("/v1/mail-api/messages", status_code=201)
    def message_send(body: dict, key: dict = Depends(surface_auth("mail_api", "mail:send"))):
        try:
            result = sending.send(
                conn, key["tenant_id"],
                sender=body.get("from") or body.get("address_id", ""),
                to=body.get("to") if isinstance(body.get("to"), list) else [body.get("to", "")],
                subject=body.get("subject", ""), text=body.get("text", ""), html=body.get("html", ""),
                cc=body.get("cc"), at=body.get("at") or body.get("scheduled_at"),
                requires_review=bool(body.get("requires_review")),
                idempotency_key=body.get("idempotency_key"),
                signature_id=body.get("signature_id"),
                in_reply_to=body.get("in_reply_to"),
                references=body.get("references"))
        except (sending.SendError, addr.AddressError) as exc:
            raise HTTPException(400, str(exc)) from exc
        audit(conn, key["tenant_id"], "message.send", actor=key["actor"], surface="mail_api",
              target=result["send_job"]["id"], detail={"transport": result["transport"]["id"]})
        return result

    @app.post("/v1/mail-api/send-jobs/{job_id}/approve")
    def message_approve(job_id: str, body: dict | None = None,
                        key: dict = Depends(surface_auth("mail_api", "mail:send"))):
        try:
            return sending.approve(conn, key["tenant_id"], job_id,
                                   approved_by=(body or {}).get("approved_by", key["actor"]))
        except sending.SendError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/v1/mail-api/messages")
    def message_list(address_id: str | None = None, limit: int = 50, q: str | None = None,
                     label: str | None = None, unread: bool | None = None,
                     archived: bool | None = False, before: str | None = None,
                     direction: str | None = None, thread_id: str | None = None,
                     key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        return sending.messages(conn, key["tenant_id"], address_id=address_id, limit=limit,
                                q=q, label=label, unread=unread, archived=archived,
                                before=before, direction=direction, thread_id=thread_id)

    @app.exception_handler(suppression.SuppressedError)
    def _suppressed(_request, exc: suppression.SuppressedError):
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=422, content=exc.to_dict())

    @app.get("/v1/mail-api/suppressions")
    def suppression_list(key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        rows = suppression.listing(conn, key["tenant_id"])
        return {"suppressions": rows, "count": len(rows)}

    @app.post("/v1/mail-api/suppressions", status_code=201)
    def suppression_add(body: dict, key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            return suppression.add(conn, key["tenant_id"], body.get("address", ""),
                                   reason=body.get("reason") or "manual",
                                   detail=body.get("detail") or "", source="api")
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.delete("/v1/mail-api/suppressions/{address}")
    def suppression_remove(address: str,
                           key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            return suppression.remove(conn, key["tenant_id"], address)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.get("/v1/mail-api/messages/{message_id}")
    def message_get(message_id: str, key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        row = conn.execute("SELECT * FROM messages WHERE tenant_id = ? AND id = ?",
                           (key["tenant_id"], message_id)).fetchone()
        if not row:
            raise HTTPException(404, f"no message {message_id}")
        data = dict(row)
        for field in ("to_addrs", "cc_addrs", "labels", "extracted", "refs"):
            data[field] = json.loads(data.get(field) or "[]" if field != "extracted" else data.get(field) or "{}")
        data["attachments"] = attachments.for_message(conn, key["tenant_id"], message_id)
        data["unread"] = data.get("read_at") is None
        return data

    def _message_row(message_id: str, tenant_id: str):
        row = conn.execute("SELECT * FROM messages WHERE tenant_id = ? AND id = ?",
                           (tenant_id, message_id)).fetchone()
        if not row:
            raise HTTPException(404, f"no message {message_id}")
        return row

    @app.get("/v1/mail-api/messages/{message_id}/links")
    def message_links(message_id: str, expand: int = 0,
                      key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        """unwrapped offline by default. expand=1 follows the chain, which tells the sender."""
        row = _message_row(message_id, key["tenant_id"])
        extracted = json.loads(row["extracted"] or "{}")
        found = extracted.get("links")
        if not found:
            found = links.extract(row["text"] or "", row["html"] or "",
                                  sender_domain=(row["from_addr"] or "").rsplit("@", 1)[-1])
        if expand:
            found = [{**link, "expanded": links.expand(link["clean"] or link["url"])}
                     for link in found]
        return {"message_id": message_id, "links": found,
                "summary": links.summarize(found), "expanded": bool(expand)}

    @app.get("/v1/mail-api/messages/{message_id}/screening")
    def message_screening(message_id: str,
                          key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        row = _message_row(message_id, key["tenant_id"])
        extracted = json.loads(row["extracted"] or "{}")
        screened = extracted.get("screening")
        if not screened:
            raise HTTPException(409, "this message was stored before screening ran; "
                                     "re-run postage message screen")
        return {"message_id": message_id, "status": row["status"],
                "trust_score": row["trust_score"], "trust_verdict": row["trust_verdict"],
                "held": row["status"] == "quarantined", **screened}

    @app.get("/v1/mail-api/attachments/{attachment_id}/text")
    def attachment_text(attachment_id: str,
                        key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        """what the file says, read locally. no model, same bytes same text."""
        try:
            row, data = attachments.read(conn, key["tenant_id"], attachment_id)
        except attachments.AttachmentError as exc:
            raise HTTPException(404, str(exc)) from exc
        stored = dict(row)
        text = stored.get("text")
        if text is None:
            read = attachment_text.text_of(data, stored["content_type"], stored["filename"])
            conn.execute("UPDATE attachments SET text = ?, text_method = ?, text_chars = ?,"
                         " text_reason = ?, text_at = ? WHERE id = ?",
                         (read["text"], read["method"], read["chars"], read["reason"],
                          db.now(), attachment_id))
            conn.commit()
            return {"attachment_id": attachment_id, "filename": stored["filename"], **read}
        return {"attachment_id": attachment_id, "filename": stored["filename"], "text": text,
                "method": stored.get("text_method"), "chars": stored.get("text_chars") or 0,
                "truncated": False, "reason": stored.get("text_reason") or "",
                "size": stored["size"]}

    @app.patch("/v1/mail-api/messages/{message_id}")
    def message_mark(message_id: str, body: dict,
                     key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            return sending.mark(conn, key["tenant_id"], message_id,
                                read=body.get("read"), archived=body.get("archived"),
                                add_labels=body.get("add_labels"),
                                remove_labels=body.get("remove_labels"),
                                set_labels=body.get("labels"))
        except sending.SendError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.get("/v1/mail-api/labels")
    def label_list(address_id: str | None = None,
                   key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        return {"labels": sending.labels(conn, key["tenant_id"], address_id=address_id)}

    @app.get("/v1/mail-api/metrics")
    def metric_list(address_id: str | None = None,
                    key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        return sending.metrics(conn, key["tenant_id"], address_id=address_id)

    @app.get("/v1/mail-api/threads")
    def thread_list(address_id: str | None = None, limit: int = 50,
                    key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        return {"threads": sending.threads(conn, key["tenant_id"], address_id=address_id,
                                           limit=limit)}

    @app.get("/v1/mail-api/threads/{thread_id}")
    def thread_get(thread_id: str, key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        try:
            return sending.thread(conn, key["tenant_id"], thread_id)
        except sending.SendError as exc:
            raise HTTPException(404, str(exc)) from exc

    # ---------------------------------------------------------------- drafts
    @app.post("/v1/mail-api/drafts", status_code=201)
    def draft_create(body: dict, key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            address = addr.get(conn, key["tenant_id"], body.get("inbox_id") or body.get("from"))
        except addr.AddressError as exc:
            raise HTTPException(400, str(exc)) from exc
        try:
            created = drafts.create(
                conn, key["tenant_id"], address_id=address.id,
                to=body.get("to") if isinstance(body.get("to"), list) else [body.get("to")],
                cc=body.get("cc"), bcc=body.get("bcc"), subject=body.get("subject", ""),
                text=body.get("text", ""), html=body.get("html"),
                in_reply_to=body.get("in_reply_to"), refs=body.get("references"),
                scheduled_at=body.get("scheduled_at") or body.get("at"),
                attachment_ids=body.get("attachment_ids"))
        except (drafts.DraftError, attachments.AttachmentError) as exc:
            raise HTTPException(400, str(exc)) from exc
        events.emit(conn, key["tenant_id"], "draft.created", address_id=address.id,
                    payload={"draft_id": created["id"]})
        return created

    @app.get("/v1/mail-api/drafts")
    def draft_list(inbox_id: str | None = None, status: str | None = "draft", limit: int = 50,
                   key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        address_id = None
        if inbox_id:
            try:
                address_id = addr.get(conn, key["tenant_id"], inbox_id).id
            except addr.AddressError as exc:
                raise HTTPException(400, str(exc)) from exc
        return {"drafts": drafts.list_drafts(conn, key["tenant_id"], address_id=address_id,
                                             status=status, limit=limit)}

    @app.get("/v1/mail-api/drafts/{draft_id}")
    def draft_get(draft_id: str, key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        try:
            return drafts.get(conn, key["tenant_id"], draft_id)
        except drafts.DraftError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.patch("/v1/mail-api/drafts/{draft_id}")
    def draft_update(draft_id: str, body: dict,
                     key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            return drafts.update(conn, key["tenant_id"], draft_id, body)
        except drafts.DraftError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.delete("/v1/mail-api/drafts/{draft_id}")
    def draft_discard(draft_id: str, key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            return drafts.discard(conn, key["tenant_id"], draft_id)
        except drafts.DraftError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.post("/v1/mail-api/drafts/{draft_id}/send")
    def draft_send(draft_id: str, body: dict | None = None,
                   key: dict = Depends(surface_auth("mail_api", "mail:send"))):
        try:
            return drafts.send(conn, key["tenant_id"], draft_id,
                               requires_review=bool((body or {}).get("requires_review")))
        except (drafts.DraftError, sending.SendError) as exc:
            raise HTTPException(400, str(exc)) from exc

    # ------------------------------------------------------------ attachments
    @app.post("/v1/mail-api/attachments", status_code=201)
    def attachment_upload(body: dict, key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        import base64 as _b64
        try:
            data = _b64.b64decode(body.get("content_base64") or "", validate=True)
        except Exception as exc:
            raise HTTPException(400, "content_base64 is not valid base64") from exc
        try:
            saved = attachments.save(conn, key["tenant_id"], filename=body.get("filename"),
                                     content_type=body.get("content_type"), data=data)
        except attachments.AttachmentError as exc:
            raise HTTPException(413, str(exc)) from exc
        return saved

    @app.get("/v1/mail-api/attachments/{attachment_id}")
    def attachment_download(attachment_id: str,
                            key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        from fastapi.responses import Response
        try:
            row, data = attachments.read(conn, key["tenant_id"], attachment_id)
        except attachments.AttachmentError as exc:
            raise HTTPException(404, str(exc)) from exc
        return Response(content=data, media_type=row["content_type"], headers={
            "Content-Disposition": f'attachment; filename="{row["filename"]}"',
            "X-Postage-Sha256": row["sha256"] or "",
        })

    @app.get("/v1/mail-api/messages/{message_id}/attachments")
    def attachment_list(message_id: str,
                        key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        return {"attachments": attachments.for_message(conn, key["tenant_id"], message_id)}

    # --------------------------------------------------------------- events
    @app.get("/v1/mail-api/events")
    def event_list(after: int = 0, address_id: str | None = None, limit: int = 100,
                   key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        return events.since(conn, key["tenant_id"], after=after, address_id=address_id,
                            limit=limit)

    # ------------------------------------------------------ quarantine actions
    @app.post("/v1/mail-api/messages/{message_id}/release")
    def message_release(message_id: str, key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        return _set_status(conn, key, message_id, "received", "message.released")

    @app.post("/v1/mail-api/messages/{message_id}/reject")
    def message_reject(message_id: str, key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        return _set_status(conn, key, message_id, "rejected", "message.rejected")

    # --------------------------------------------------------------- webhooks
    @app.post("/v1/mail-api/webhooks", status_code=201)
    def webhook_create(body: dict, key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            created = webhooks.add_endpoint(
                conn, key["tenant_id"], url=body.get("url", ""),
                events=body.get("events"), label=body.get("label"))
        except webhooks.WebhookError as exc:
            raise HTTPException(400, str(exc)) from exc
        audit(conn, key["tenant_id"], "webhook.add", actor=key["actor"], surface="mail_api",
              target=created["id"], detail={"url": created["url"]})
        return {"webhook": created,
                "note": "the secret is shown once; verify X-Postage-Signature against it"}

    @app.get("/v1/mail-api/webhooks")
    def webhook_list(key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        return {"webhooks": webhooks.list_endpoints(conn, key["tenant_id"])}

    @app.post("/v1/mail-api/webhooks/{endpoint_id}/test")
    def webhook_test(endpoint_id: str,
                     key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            return webhooks.send_test(conn, key["tenant_id"], endpoint_id)
        except webhooks.WebhookError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.get("/v1/mail-api/webhooks/{endpoint_id}/deliveries")
    def webhook_deliveries(endpoint_id: str, limit: int = 50,
                           key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        return {"deliveries": webhooks.deliveries(conn, key["tenant_id"],
                                                  endpoint_id=endpoint_id, limit=limit)}

    @app.delete("/v1/mail-api/webhooks/{endpoint_id}")
    def webhook_disable(endpoint_id: str,
                        key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            return {"webhook": webhooks.disable(conn, key["tenant_id"], endpoint_id)}
        except webhooks.WebhookError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.patch("/v1/mail-api/inboxes/{inbox_id}")
    def inbox_update(inbox_id: str, body: dict,
                     key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            address = addr.get(conn, key["tenant_id"], inbox_id)
        except addr.AddressError as exc:
            raise HTTPException(404, str(exc)) from exc
        return addr.update_settings(conn, key["tenant_id"], address.id, body)

    @app.post("/v1/mail-api/aliases/{alias_id}/targets", status_code=201)
    def alias_target_add(alias_id: str, body: dict,
                         key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            return addr.add_alias_target(conn, key["tenant_id"], alias_id=alias_id,
                                        address_id=body.get("address_id", ""))
        except addr.AddressError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.delete("/v1/mail-api/aliases/{alias_id}/targets/{address_id}")
    def alias_target_remove(alias_id: str, address_id: str,
                            key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        return addr.remove_alias_target(conn, key["tenant_id"], alias_id=alias_id,
                                        address_id=address_id)

    # ------------------------------------------------------- credentials & infra
    @app.post("/v1/mail-api/addresses/{address_id}/passwords", status_code=201)
    def password_create(address_id: str, body: dict | None = None,
                        key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            result = addr.issue_password(conn, key["tenant_id"], address_id,
                                         label=(body or {}).get("label"))
        except addr.AddressError as exc:
            raise HTTPException(400, str(exc)) from exc
        audit(conn, key["tenant_id"], "address.password.issue", actor=key["actor"],
              surface="mail_api", target=address_id)
        return {"credential": result,
                "note": "shown once. use it for smtp submission on port 587"}

    @app.get("/v1/mail-api/addresses/{address_id}/passwords")
    def password_list(address_id: str, key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        return {"address_id": address_id,
                "passwords": addr.passwords(conn, key["tenant_id"], address_id)}

    @app.delete("/v1/mail-api/passwords/{password_id}")
    def password_revoke(password_id: str, key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        return {"revoked": addr.revoke_password(conn, key["tenant_id"], password_id)}

    @app.get("/v1/mail-api/infra")
    def infra(key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        tenant = key["tenant_id"]
        owned = [dom.serialize(conn, d) for d in dom.list_domains(conn, tenant)]
        addresses = addr.list_addresses(conn, tenant)
        return {
            "smtp": {"inbound_port": 25, "submission_port": 587, "hostname": dnsauth.MAIL_HOST},
            "dns": {"authority": "postage", "nameservers": list(dnsauth.NS_NAMES),
                    "public_ip": dnsauth.PUBLIC_IP},
            "outbound": {"mode": "smarthost" if delivery.SMARTHOST else "direct",
                         "port": delivery.PORT, "queue": delivery.report(conn, tenant)},
            "domains": [{"name": d["name"], "health": d.get("health")} for d in owned],
            "counts": {
                "addresses": len(addresses),
                "inboxes": sum(1 for a in addresses if a.kind == "inbox"),
                "aliases": sum(1 for a in addresses if a.kind == "alias"),
                "relays": sum(1 for a in addresses if a.kind == "relay"),
                "masked": sum(1 for a in addresses if a.kind == "masked"),
                "temps": sum(1 for a in addresses if a.kind == "temp"),
            },
            "dkim_keys": conn.execute("SELECT COUNT(*) AS n FROM dkim_keys").fetchone()["n"],
        }

    @app.post("/v1/mail-api/queue/flush")
    def queue_flush(key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        results = delivery.flush(conn, key["tenant_id"])
        return {"flushed": len(results),
                "results": [{"message_id": r.message_id, "delivered": r.delivered,
                             "attempts": [a.__dict__ for a in r.attempts]} for r in results]}

    @app.post("/v1/mail-api/ingest/{provider}", status_code=202)
    async def ingest(provider: str, request: Request,
                     x_postage_ingest_secret: str | None = Header(default=None)):
        """file a message the smtp listener never saw: an import, a replay, or a test.
        the shared secret keeps it off the public internet; our own mail key also works
        so an agent can drop a message into its own inbox without a second credential."""
        body = await request.json()
        secret = x_postage_ingest_secret or body.get("secret")
        authorised = secret and secret == ingest_secret()
        if not authorised:
            token = (request.headers.get("authorization") or "").removeprefix("Bearer ").strip()
            authorised = bool(token) and key_surface(token) == "mail_api"
        if not authorised:
            raise HTTPException(403, "bad ingest secret")
        try:
            return sending.ingest(conn, body.get("tenant_id", tenant_id), body, provider=provider)
        except sending.SendError as exc:
            raise HTTPException(400, str(exc)) from exc

    # ------------------------------------------------------------------ per-inbox smtp
    #
    # the two halves are deliberately separate resources: an inbox authenticates and
    # sends, an alias receives. an alias has no password to issue and no identity to
    # claim, which is the same rule mailcow enforces by refusing alias logins outright.
    @app.post("/v1/mail-api/inboxes/{inbox_id}/rename")
    def inbox_rename(inbox_id: str, body: dict,
                     key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        """the old address becomes an alias, and every message stays where it was."""
        try:
            return addr.rename(conn, key["tenant_id"], inbox_id,
                               local_part=body.get("local_part"),
                               new_address=body.get("address"))
        except addr.AddressError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/v1/mail-api/inboxes/{inbox_id}/smtp")
    def inbox_smtp(inbox_id: str, key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        try:
            address = addr.get(conn, key["tenant_id"], inbox_id)
        except addr.AddressError as exc:
            raise HTTPException(404, str(exc)) from exc
        if address.kind != "inbox":
            raise HTTPException(400, f"a {address.kind} does not authenticate or send")
        return {
            "inbox": address.address,
            "smtp": {"host": dnsauth.MAIL_HOST, "port": 587, "starttls": "required",
                     "username": address.address},
            "imap": {"host": dnsauth.MAIL_HOST, "port": 143, "starttls": "required",
                     "username": address.address},
            "send_as": addr.send_as_list(conn, key["tenant_id"], address.address),
            "note": "one credential per inbox; a password here cannot send as a sibling",
        }

    @app.post("/v1/mail-api/inboxes/{inbox_id}/smtp/password", status_code=201)
    def inbox_smtp_password(inbox_id: str, body: dict | None = None,
                            key: dict = Depends(surface_auth("mail_api", "mail:send"))):
        try:
            address = addr.get(conn, key["tenant_id"], inbox_id)
            if address.kind != "inbox":
                raise addr.AddressError(f"a {address.kind} does not authenticate")
            return addr.issue_password(conn, key["tenant_id"], address.id,
                                       label=(body or {}).get("label", "api"))
        except addr.AddressError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/v1/mail-api/inboxes/{inbox_id}/send-as")
    def inbox_send_as(inbox_id: str, key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        try:
            return {"send_as": addr.send_as_list(conn, key["tenant_id"], inbox_id)}
        except addr.AddressError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.post("/v1/mail-api/inboxes/{inbox_id}/send-as", status_code=201)
    def inbox_send_as_grant(inbox_id: str, body: dict,
                            key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            return addr.grant_send_as(conn, key["tenant_id"], inbox_id, body["address"])
        except (addr.AddressError, KeyError) as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.delete("/v1/mail-api/inboxes/{inbox_id}/send-as/{address}")
    def inbox_send_as_revoke(inbox_id: str, address: str,
                             key: dict = Depends(surface_auth("mail_api", "mail:write"))):
        try:
            return addr.revoke_send_as(conn, key["tenant_id"], inbox_id, address)
        except addr.AddressError as exc:
            raise HTTPException(404, str(exc)) from exc

    # jmap rides on the same app and store: tier one is read and sync
    jmap.attach(app, conn)

    return app


def _set_status(conn: sqlite3.Connection, key: dict, message_id: str, status: str,
                event: str) -> dict:
    row = conn.execute("SELECT * FROM messages WHERE tenant_id = ? AND id = ?",
                       (key["tenant_id"], message_id)).fetchone()
    if not row:
        raise HTTPException(404, f"no message {message_id}")
    conn.execute("UPDATE messages SET status = ? WHERE id = ?", (status, message_id))
    conn.commit()
    events.emit(conn, key["tenant_id"], event, address_id=row["address_id"],
                message_id=message_id, thread_id=row["thread_id"])
    return {"message_id": message_id, "status": status}


def _domain_or_404(conn: sqlite3.Connection, tenant_id: str, key: str) -> dict:
    try:
        return dom.get_domain(conn, tenant_id, key)
    except dom.DomainError as exc:
        raise HTTPException(404, str(exc)) from exc


def _credential(conn: sqlite3.Connection, tenant_id: str, kind: str) -> dict | None:
    """the one vendor secret we still keep: the registrar's, because buying a name from
    spaceship or porkbun is not something we can do for you."""
    row = conn.execute(
        "SELECT * FROM credentials WHERE tenant_id = ? AND kind = ? AND status != 'revoked'"
        " ORDER BY created_at DESC LIMIT 1", (tenant_id, kind)).fetchone()
    return jloads(row["secret"]) if row else None
