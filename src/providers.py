"""the only outside vendor left: the registrar.

we run the mail server and the zone, so there is no email vendor table here any more.
what remains is the thing a person cannot self-host: buying a name from an icann
registrar. both entries below describe how to buy and how to point the name at us.
the competitive research that used to live in this file is in journal/04.
"""
from __future__ import annotations

REGISTRARS: dict[str, dict] = {
    "spaceship": {
        "label": "Spaceship",
        "api": True,
        "api_base": "https://spaceship.dev/api/v1",
        "auth": ["X-Api-Key", "X-Api-Secret"],
        "docs": "https://docs.spaceship.dev/",
        "can": {"register": True, "renew": True, "transfer": True,
                "set_nameservers": True, "dns": True},
        "dns_write_mode": "full_replace",
        "async": "spaceship-async-operationid",
        "quirks": [
            "the dns put endpoint wants the full authoritative record set; anything you "
            "omit is deleted, which is why our zone writer never talks to it directly",
            "domain info is rate limited per domain, so provisioning caches",
        ],
    },
    "porkbun": {
        "label": "Porkbun",
        "api": True,
        "api_base": "https://api.porkbun.com/api/json/v3",
        "auth": ["apikey", "secretapikey"],
        "docs": "https://porkbun.com/api/json/v3/documentation",
        "can": {"register": True, "renew": True, "transfer": False,
                "set_nameservers": True, "dns": True},
        "dns_write_mode": "per_record",
        "async": None,
        "quirks": [
            "credentials go in the request body, not headers",
            "a new domain is locked for 60 days before it can transfer out",
        ],
    },
    "manual": {
        "label": "somewhere else (browser handoff)",
        "api": False,
        "api_base": None,
        "auth": [],
        "docs": None,
        "can": {"register": False, "renew": False, "transfer": False,
                "set_nameservers": False, "dns": False},
        "dns_write_mode": "none",
        "async": None,
        "quirks": [
            "used when a tld or a premium name cannot be bought through an api, or when "
            "the account is not ours to automate; the handoff task says what to click",
        ],
    },
}
