"""recipes: the three honest ways a domain can end up receiving mail here.

`selfhosted` is the normal one and the only one that gives you the whole feature set:
we are the mx, we serve the zone, so aliases, catch-alls, temps and scoped dns all work.

`byo_ns` is for a domain whose dns stays with its current host: same mail server, but you
paste our records instead of delegating. the catch-alls and scoped dns api still work,
they just have no effect until the records are published.

`forward_out` is the legacy path kept for domains we do not host mail for: registrar
catch-all into somebody's existing inbox. it is here because people arrive with a domain
already parked, not because it is a good way to run an agent's mail. it cannot do
aliases, temps, relay revocation or scoped dns, and the plan says so out loud.
"""
from __future__ import annotations

import sqlite3

from . import dnsauth, domains as dom


class RecipeError(ValueError):
    pass


RECIPES: dict[str, dict] = {
    "selfhosted": {
        "label": "self-hosted (postage is the mx)",
        "summary": "we serve the zone and the mailbox. everything in the product works.",
        "mode": "managed",
        "dns_control": True,
        "needs": ["nameserver delegation to postage"],
        "unlocks": ["true inboxes", "aliases", "relays", "masked", "temps",
                    "catch-all on domain and subdomain", "scoped dns api", "dkim rotation"],
        "limits": ["you own ip reputation", "port 25 must be open on the host"],
        "cost": {"per_inbox": 0, "per_domain": 0, "you_pay": "the host, nothing per address"},
    },
    "byo_ns": {
        "label": "bring your own dns",
        "summary": "our mail server, your existing nameservers. paste five records.",
        "mode": "byo_dns",
        "dns_control": False,
        "needs": ["mx", "spf", "dkim", "dmarc published by hand"],
        "unlocks": ["true inboxes", "aliases", "relays", "masked", "temps", "catch-all"],
        "limits": ["no scoped dns api", "dkim rotation is manual"],
        "cost": {"per_inbox": 0, "per_domain": 0, "you_pay": "the host, nothing per address"},
    },
    "forward_out": {
        "label": "forward out (legacy)",
        "summary": "registrar catch-all into an inbox you already have. no mailboxes here.",
        "mode": "forward_only",
        "dns_control": False,
        "needs": ["registrar catch-all forwarding", "smtp send-as at your existing mailbox"],
        "unlocks": ["a domain that looks professional on replies"],
        "limits": ["no true inboxes", "no aliases, relays, masked or temps",
                   "no scoped dns", "forwarding breaks spf alignment on the way in"],
        "cost": {"per_inbox": 0, "per_domain": 0, "you_pay": "nothing"},
    },
}


def plan(conn: sqlite3.Connection, domain: dict, recipe: str, *,
         google_user: str | None = None, target: str | None = None) -> dict:
    spec = RECIPES.get(recipe)
    if not spec:
        raise RecipeError(f"unknown recipe '{recipe}'. one of: {', '.join(RECIPES)}")

    if recipe == "forward_out":
        if not (google_user or target):
            raise RecipeError("forward_out needs target=<inbox to forward to>")
        records = dom.free_forward_records(domain, google_user or target)
        return {
            "recipe": recipe, "domain": domain["name"], **spec,
            "records": records, "mail_host": None,
            "zone": None, "dns_control": spec["dns_control"], "mode": spec["mode"],
            "caveats": [
                "forwarding rewrites the envelope, so it breaks spf alignment for the original sender",
                "replies go out through your existing mailbox's smtp, not ours",
                "there is no mailbox here to hold state: no threads, no trust scores, no temps",
            ],
        }

    records = dom.provisioning_records({**domain, "mail_host": domain.get("mail_host") or dnsauth.MAIL_HOST})
    return {
        "recipe": recipe, "domain": domain["name"], **spec,
        "records": records,
        "mail_host": domain.get("mail_host") or dnsauth.MAIL_HOST,
        "nameservers": list(dnsauth.NS_NAMES),
        "dns_control": spec["dns_control"], "mode": spec["mode"],
        "zone": None,
        "caveats": ([] if recipe == "selfhosted" else
                    ["records must be published before any of this works",
                     "dkim rotation will not reach your nameservers automatically"]),
    }


def apply(conn: sqlite3.Connection, tenant_id: str, domain: dict, recipe: str,
          *, target: str | None = None, google_user: str | None = None) -> dict:
    spec = RECIPES.get(recipe)
    if not spec:
        raise RecipeError(f"unknown recipe '{recipe}'. one of: {', '.join(RECIPES)}")

    if recipe == "forward_out":
        planned = plan(conn, domain, recipe, google_user=google_user, target=target)
        dom.write_records(conn, domain, planned["records"])
        from . import routing
        routing.set_catch_all(conn, tenant_id, domain, action="forward",
                              target=target or google_user)
        dom.set_mode(conn, domain["id"], mode=spec["mode"], dns_control=False)
        return {**planned, "applied": True,
                "health": dom.refresh_health(conn, dom.get_domain(conn, tenant_id, domain["id"]))}

    if not dnsauth.active_key(conn, domain["id"]):
        dnsauth.rotate_dkim(conn, domain)
    dnsauth.ensure_zone(conn, domain)
    if recipe == "selfhosted":
        dom.mark_registered(conn, domain["id"], nameservers=list(dnsauth.NS_NAMES))
    dom.set_mode(conn, domain["id"], mode=spec["mode"], dns_control=spec["dns_control"])
    fresh = dom.get_domain(conn, tenant_id, domain["id"])
    planned = plan(conn, fresh, recipe)
    return {
        **planned,
        "applied": True,
        "dns_control": spec["dns_control"],
        "zone": dnsauth.zone_text(conn, domain["id"]),
        "health": dom.refresh_health(conn, fresh),
        "next": ("delegate the domain to " + ", ".join(dnsauth.NS_NAMES)
                 if recipe == "selfhosted" else "publish the records above"),
    }
