"""registrar clients. live when a credential is present, deterministic when not.

the simulate branch is not a toy: it is what lets the whole product be exercised
in tests and demos without spending money on a domain.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from .providers import REGISTRARS


def http_json(url: str, *, method: str = "GET", headers: dict | None = None,
              body: dict | None = None, timeout: int = 20) -> tuple[int, dict, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("accept", "application/json")
    req.add_header("content-type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as res:
            raw = res.read().decode() or "{}"
            return res.status, dict(res.headers), json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode() or "{}"
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = {"raw": raw}
        raise RuntimeError(f"upstream {exc.code} from {url}: {payload}") from exc


def _fake_price(tld: str, premium: bool) -> float:
    base = {"com": 9.98, "io": 32.98, "dev": 12.98, "app": 14.98, "email": 24.98,
            "ai": 79.98, "co": 24.98}.get(tld, 11.98)
    return round(base * (12 if premium else 1), 2)


def _stable(name: str) -> int:
    h = 2166136261
    for ch in name:
        h = ((h ^ ord(ch)) * 16777619) & 0xFFFFFFFF
    return h


def simulate_availability(name: str) -> dict:
    h = _stable(name)
    tld = name.split(".", 1)[1] if "." in name else "com"
    premium = h % 17 == 0
    return {
        "domain": name,
        "available": h % 5 != 0,
        "premium": premium,
        "price": _fake_price(tld, premium),
        "renewal_price": round(_fake_price(tld, premium) * 1.05, 2),
        "currency": "USD",
        "price_class": "premium" if premium else "standard",
        "simulated": True,
    }


class Registrar:
    kind = "base"

    def __init__(self, creds: dict | None = None):
        self.creds = creds or {}

    @property
    def live(self) -> bool:
        return False

    @property
    def capabilities(self) -> dict:
        return REGISTRARS[self.kind]["can"]

    def check(self, names: list[str]) -> list[dict]:
        return [simulate_availability(n) for n in names]

    def register(self, domain: str, years: int = 1, auto_renew: bool = False,
                 privacy: str = "high", contacts: dict | None = None) -> dict:
        return {"accepted": False, "mode": "browser_handoff",
                "handoff": {"domain": domain, "years": years,
                            "steps": ["open the registrar checkout",
                                      "complete the purchase",
                                      "confirm the domain appears in the account",
                                      "return the nameservers to postage"]}}

    def renew(self, domain: str, years: int = 1) -> dict:
        return {"accepted": False, "mode": "manual"}

    def set_nameservers(self, domain: str, hosts: list[str]) -> dict:
        return {"ok": False, "mode": "manual", "hosts": hosts}

    def list_records(self, domain: str) -> list[dict]:
        return [
            {"name": domain, "type": "MX", "value": "10 inbound.postage.email", "ttl": 3600, "purpose": "mx"},
            {"name": domain, "type": "TXT", "value": "v=spf1 include:postage.email ~all", "ttl": 3600, "purpose": "spf"},
            {"name": f"postage._domainkey.{domain}", "type": "TXT", "value": "v=DKIM1; k=rsa; p=SIMULATED", "ttl": 3600, "purpose": "dkim"},
            {"name": f"_dmarc.{domain}", "type": "TXT", "value": "v=DMARC1; p=quarantine", "ttl": 3600, "purpose": "dmarc"},
        ]

    def put_records(self, domain: str, records: list[dict]) -> dict:
        return {"ok": False, "mode": "simulate", "count": len(records)}


class Spaceship(Registrar):
    kind = "spaceship"
    base = REGISTRARS["spaceship"]["api_base"]

    @property
    def live(self) -> bool:
        return bool(self.creds.get("api_key") and self.creds.get("api_secret"))

    @property
    def _headers(self) -> dict:
        return {"X-Api-Key": self.creds.get("api_key", ""),
                "X-Api-Secret": self.creds.get("api_secret", "")}

    def check(self, names: list[str]) -> list[dict]:
        if not self.live:
            return [simulate_availability(n) for n in names]
        _, _, payload = http_json(f"{self.base}/domains/available", method="POST",
                                  headers=self._headers, body={"domains": names})
        rows = payload.get("domains") or payload.get("items") or []
        return [{"domain": r.get("domain") or r.get("name"),
                 "available": r.get("available", r.get("isAvailable")),
                 "premium": r.get("isPremium", False),
                 "price": r.get("price"),
                 "renewal_price": r.get("renewalPrice"),
                 "currency": r.get("currency", "USD"),
                 "price_class": r.get("priceClass", "standard")} for r in rows]

    def register(self, domain: str, years: int = 1, auto_renew: bool = False,
                 privacy: str = "high", contacts: dict | None = None) -> dict:
        if not self.live:
            return {"accepted": True, "mode": "simulate", "operation_id": f"sim_register_{_stable(domain)}"}
        status, headers, payload = http_json(
            f"{self.base}/domains/{domain}", method="POST", headers=self._headers,
            body={"autoRenew": auto_renew, "years": years,
                  "privacyProtection": {"level": privacy, "userConsent": True},
                  "contacts": contacts or {}},
        )
        return {"accepted": status == 202, "mode": "live",
                "operation_id": headers.get("spaceship-async-operationid") or payload.get("operationId")}

    def renew(self, domain: str, years: int = 1) -> dict:
        if not self.live:
            return {"accepted": True, "mode": "simulate"}
        status, headers, _ = http_json(f"{self.base}/domains/{domain}/renew", method="POST",
                                       headers=self._headers, body={"years": years})
        return {"accepted": status == 202, "mode": "live",
                "operation_id": headers.get("spaceship-async-operationid")}

    def set_nameservers(self, domain: str, hosts: list[str]) -> dict:
        if not self.live:
            return {"ok": True, "mode": "simulate", "hosts": hosts}
        http_json(f"{self.base}/domains/{domain}/nameservers", method="PUT",
                  headers=self._headers, body={"provider": "custom", "hosts": hosts})
        return {"ok": True, "mode": "live", "hosts": hosts}

    def list_records(self, domain: str) -> list[dict]:
        if not self.live:
            return super().list_records(domain)
        _, _, payload = http_json(f"{self.base}/domains/{domain}/records", headers=self._headers)
        return [{"name": r.get("name"), "type": r.get("type"),
                 "value": r.get("address") or r.get("value") or r.get("content"),
                 "ttl": r.get("ttl"), "priority": r.get("priority"), "purpose": "custom"}
                for r in payload.get("items", [])]

    def put_records(self, domain: str, records: list[dict]) -> dict:
        if not self.live:
            return {"ok": True, "mode": "simulate", "count": len(records)}
        http_json(f"{self.base}/domains/{domain}/records", method="PUT", headers=self._headers,
                  body={"items": [{"type": r["type"], "name": r["name"],
                                   "address": r["value"], "ttl": r.get("ttl", 3600),
                                   **({"priority": r["priority"]} if r.get("priority") else {})}
                                  for r in records]})
        return {"ok": True, "mode": "live", "count": len(records)}


class Porkbun(Registrar):
    kind = "porkbun"
    base = REGISTRARS["porkbun"]["api_base"]

    @property
    def live(self) -> bool:
        return bool(self.creds.get("api_key") and self.creds.get("secret_api_key"))

    def _call(self, path: str, body: dict | None = None) -> dict:
        payload = {"apikey": self.creds.get("api_key"),
                   "secretapikey": self.creds.get("secret_api_key"), **(body or {})}
        _, _, data = http_json(f"{self.base}{path}", method="POST", body=payload)
        if data.get("status") == "ERROR":
            raise RuntimeError(data.get("message", "porkbun error"))
        return data

    def check(self, names: list[str]) -> list[dict]:
        if not self.live:
            return [simulate_availability(n) for n in names]
        out = []
        for name in names:
            data = self._call(f"/domain/checkDomain/{name}")
            response = data.get("response", {})
            out.append({"domain": name, "available": response.get("avail") == "yes",
                        "premium": response.get("type") == "PREMIUM",
                        "price": float(response.get("price") or 0),
                        "currency": "USD",
                        "price_class": str(response.get("type", "")).lower() or "standard"})
        return out

    def register(self, domain: str, years: int = 1, auto_renew: bool = False,
                 privacy: str = "high", contacts: dict | None = None) -> dict:
        if not self.live:
            return {"accepted": True, "mode": "simulate", "operation_id": f"sim_register_{_stable(domain)}"}
        data = self._call(f"/domain/create/{domain}", {"years": years, **(contacts or {})})
        return {"accepted": True, "mode": "live", "operation_id": data.get("orderId")}

    def renew(self, domain: str, years: int = 1) -> dict:
        if not self.live:
            return {"accepted": True, "mode": "simulate"}
        self._call(f"/domain/renew/{domain}", {"years": years})
        return {"accepted": True, "mode": "live"}

    def set_nameservers(self, domain: str, hosts: list[str]) -> dict:
        if not self.live:
            return {"ok": True, "mode": "simulate", "hosts": hosts}
        self._call(f"/domain/updateNs/{domain}", {"ns": hosts})
        return {"ok": True, "mode": "live", "hosts": hosts}

    def list_records(self, domain: str) -> list[dict]:
        if not self.live:
            return super().list_records(domain)
        data = self._call(f"/dns/retrieve/{domain}")
        return [{"name": r.get("name"), "type": r.get("type"), "value": r.get("content"),
                 "ttl": int(r.get("ttl") or 3600),
                 "priority": int(r["prio"]) if r.get("prio") else None, "purpose": "custom"}
                for r in data.get("records", [])]

    def put_records(self, domain: str, records: list[dict]) -> dict:
        if not self.live:
            return {"ok": True, "mode": "simulate", "count": len(records)}
        for r in records:
            self._call(f"/dns/create/{domain}", {
                "name": r["name"], "type": r["type"], "content": r["value"],
                "ttl": str(r.get("ttl", 3600)),
                **({"prio": str(r["priority"])} if r.get("priority") else {})})
        return {"ok": True, "mode": "live", "count": len(records)}


class BrowserHandoff(Registrar):
    kind = "manual"


def for_registrar(kind: str, creds: dict | None = None) -> Registrar:
    if kind not in REGISTRARS:
        raise ValueError(f"unknown registrar {kind}")
    return {"spaceship": Spaceship, "porkbun": Porkbun, "cloudflare": BrowserHandoff,
            "manual": BrowserHandoff}[kind](creds)


def handoff_task(domain: str, years: int = 1) -> dict[str, Any]:
    """what a browser-use worker needs to finish a purchase the API refused."""
    return {
        "domain": domain,
        "years": years,
        "url": f"https://www.spaceship.com/domain-search/?query={domain}",
        "steps": ["search the name", "add it to the cart", "complete checkout with the saved card",
                  "copy the nameservers from the confirmation", "resume postage with those nameservers"],
        "resume": f"postage domain attach {domain} --nameservers ns1,ns2",
    }
