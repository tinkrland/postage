"""links, taken apart.

a tracking link is a claim about where a link goes, wrapped in a lie. the agent
should see the destination and the tracking it would report back, not the wrapper.
nothing here calls a model, and by default nothing here touches the network:
unwrapping known redirectors and stripping known tracking parameters is a string
operation, so it is fast, repeatable and auditable. following the chain for real is
opt-in, because it tells the sender you opened the mail.

the vocabulary is wheregoes-shaped: a link has a clean destination, the tracking it
carried, the hops if we followed them, and the signals that make it suspicious.
"""
from __future__ import annotations

import ipaddress
import re
import urllib.error
import urllib.parse
import urllib.request
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit, unquote

# parameters that exist to identify the reader, not to change the destination
TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
    "utm_name", "utm_cid", "utm_reader", "utm_social", "utm_brand", "utm_social-type",
    "gclid", "gclsrc", "dclid", "gbraid", "wbraid", "srsltid", "msclkid", "yclid",
    "twclid", "ttclid", "li_fat_id", "igshid", "fbclid", "epik", "s_kwcid", "ef_id",
    "mc_cid", "mc_eid", "mkt_tok", "_hsenc", "_hsmi", "hsctatracking", "vero_id",
    "wickedid", "oly_enc_id", "oly_anon_id", "sc_cid", "sscid", "rb_clickid",
    "_ga", "_gl", "trk", "trkcampaign", "cmp", "campaign_id", "ad_id", "adset_id",
    "spm", "scm", "ns_campaign", "ns_mchannel", "ns_source", "ns_linkname",
    "s_cid", "elqtrackid", "elqtrack", "assettype", "assetid", "campaignid",
}

# a parameter that carries the real destination inside a wrapper
TARGET_PARAMS = {"url", "u", "q", "target", "redirect", "redirect_uri", "dest",
                 "destination", "to", "link", "continue", "next", "r", "a"}

# hosts that exist to wrap another link. matched as suffixes, never as the whole host.
REDIRECTORS = (
    "safelinks.protection.outlook.com", "urldefense.proofpoint.com",
    "linkprotect.cudasvc.com", "www.google.com", "google.com", "l.facebook.com",
    "l.instagram.com", "l.linkedin.com", "www.linkedin.com", "www.youtube.com",
    "youtube.com", "redirectingat.com", "out.reddit.com", "href.li",
    "link.medium.com", "click.linksynergy.com", "go.skimresources.com",
    "t.newsletter.com", "email.mg", "mailchi.mp", "clicks.mailchimp.com",
)

# hosts that hide the destination behind a redirect we cannot decode offline
SHORTENERS = {
    "bit.ly", "bitly.com", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "is.gd", "v.gd", "bl.ink", "s.id",
    "lnkd.in", "trib.al", "dlvr.it", "ift.tt", "x.gd", "shorte.st", "adf.ly",
    "rb.gy", "tiny.cc", "urlz.fr", "1url.com", "short.gy", "amzn.to", "youtu.be",
    "spoti.fi", "apple.co", "nvz.to", "lnk.to", "t.ly", "surl.li", "tidd.ly",
}

# hosts whose whole job is to record the click. no target to recover.
TRACKER_HOSTS = ("list-manage.com", "mailchimp.com", "hubspotlinks.com", "hubspotemail.net",
                 "sendgrid.net", "mandrillapp.com", "mailgun.org", "rsgsv.net",
                 "beehiiv.com", "substack.com", "convertkit-mail.com", "klclick.com",
                 "klaviyomail.com", "cmail19.com", "cmail20.com", "createsend1.com",
                 "email.mg", "mailtrack.io", "customeriomail.com", "iterable.com")

# .com is deliberately absent: as a suffix it collides with every .com host
EXECUTABLE_SUFFIXES = (".exe", ".scr", ".msi", ".bat", ".cmd", ".pif", ".jar",
                       ".js", ".jse", ".vbs", ".vbe", ".hta", ".apk", ".dmg", ".iso",
                       ".lnk", ".ps1", ".wsf", ".docm", ".xlsm", ".pptm")

# brands whose name in a link is worth checking against the domain it sits on
BRANDS = ("paypal", "apple", "microsoft", "google", "amazon", "netflix", "docusign",
          "dropbox", "coinbase", "binance", "stripe", "chase", "wellsfargo", "hsbc",
          "outlook", "office365", "icloud", "github", "linkedin", "facebook", "meta",
          "instagram", "whatsapp", "telegram", "zoom", "slack", "notion", "openai")

HOMOGLYPHS = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("1", "i"),
              ("5", "s"), ("3", "e"), ("4", "a"), ("@", "a"), ("$", "s"))

URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
ANCHOR_RE = re.compile(r"<a\b[^>]*?href\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().strip(".")
    except ValueError:
        return ""


def strip_tracking(url: str) -> tuple[str, list[str]]:
    """drop the parameters that identify the reader. keep everything else, order included."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url, []
    if not parts.query:
        return url, []
    kept, removed = [], []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if key.lower() in TRACKING_PARAMS:
            removed.append(key)
        else:
            kept.append((key, value))
    if not removed:
        return url, []
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(kept, doseq=True), parts.fragment)), removed


def _embedded_target(url: str) -> str | None:
    """a wrapper carries its destination in a parameter, usually url-encoded twice."""
    try:
        query = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    except ValueError:
        return None
    for key, value in query:
        if key.lower() not in TARGET_PARAMS:
            continue
        candidate = value
        for _ in range(3):                      # proofpoint and friends double-encode
            if candidate.lower().startswith(("http://", "https://")):
                return candidate
            decoded = unquote(candidate)
            if decoded == candidate:
                break
            candidate = decoded
        if candidate.lower().startswith(("http://", "https://")):
            return candidate
    return None


def _kind(host: str) -> str:
    if not host:
        return "unknown"
    if host in SHORTENERS or any(host.endswith("." + s) for s in SHORTENERS):
        return "shortener"
    if any(host == r or host.endswith("." + r) for r in TRACKER_HOSTS):
        return "tracker"
    if any(host == r or host.endswith("." + r) for r in REDIRECTORS):
        return "redirector"
    return "direct"


def _distance(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 9
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1,
                               previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def _skeleton(host: str) -> str:
    for fake, real in HOMOGLYPHS:
        host = host.replace(fake, real)
    return host


def _lookalike(host: str, against: str | None) -> str | None:
    """which brand this host is pretending to be, if any."""
    if not host:
        return None
    label = host.split(".")[0]
    skeleton = _skeleton(label)
    # the sender's own domain is what a link is compared *against*, never a brand
    # a link might be imitating, or every mail from a typo-domain would accuse itself
    for brand in BRANDS:
        if brand in label and label != brand:
            return brand
        if brand in skeleton and skeleton != label:
            return brand
        if _distance(skeleton, brand) <= 1 and skeleton != brand:
            return brand
    return None


def analyze(url: str, *, sender_domain: str | None = None) -> dict:
    """one link, unwrapped and judged. no network."""
    raw = url.strip()
    clean, removed = strip_tracking(raw)
    hops: list[str] = []
    current = clean
    kind = _kind(_host(current))
    for _ in range(5):
        if kind not in ("redirector",):
            break
        target = _embedded_target(current)
        if not target:
            break
        hops.append(current)
        current, also = strip_tracking(target)
        removed.extend(also)
        kind = _kind(_host(current))

    host = _host(current)
    signals: list[str] = []
    try:
        parts = urlsplit(current)
    except ValueError:
        parts = None
    if host.startswith("xn--") or ".xn--" in host:
        signals.append("punycode")
    if host:
        try:
            ipaddress.ip_address(host)
            signals.append("ip_literal")
        except ValueError:
            pass
    if parts and "@" in (parts.netloc or ""):
        signals.append("userinfo")
    if parts and parts.scheme == "http":
        signals.append("plain_http")
    if parts and parts.port and parts.port not in (80, 443):
        signals.append("nonstandard_port")
    if host.count(".") >= 4:
        signals.append("deep_subdomain")
    if len(removed) >= 3:
        signals.append("tracking_heavy")
    if kind == "shortener":
        signals.append("shortener")
    if kind == "tracker":
        signals.append("opaque_tracker")
    path = (urlsplit(current).path or "").lower()
    if path.endswith(EXECUTABLE_SUFFIXES):
        signals.append("executable")
    brand = _lookalike(host, sender_domain)
    if brand:
        signals.append(f"lookalike:{brand}")

    return {
        "url": raw,
        "clean": current,
        "host": host,
        "kind": kind,
        "tracking_removed": sorted(set(removed)),
        "hops": hops,
        "signals": sorted(set(signals)),
    }


def extract(text: str = "", html: str = "", *, sender_domain: str | None = None) -> list[dict]:
    """every link in a message, with the anchor text that hid it."""
    found: list[dict] = []
    seen: set[str] = set()
    for match in ANCHOR_RE.finditer(html or ""):
        href, label = match.group(1).strip(), TAG_RE.sub(" ", match.group(2)).strip()
        if not href.lower().startswith(("http://", "https://")):
            continue
        item = analyze(href, sender_domain=sender_domain)
        item["anchor_text"] = label[:200]
        if label and re.search(r"https?://|[a-z0-9-]+\.[a-z]{2,}", label, re.I):
            label_host = _host(label if "://" in label else f"http://{label.split()[0]}")
            if label_host and item["host"] and label_host != item["host"]:
                item["signals"] = sorted(set(item["signals"] + ["anchor_mismatch"]))
        if item["url"] not in seen:
            seen.add(item["url"])
            found.append(item)
    for raw in URL_RE.findall(f"{text or ''}\n{TAG_RE.sub(' ', html or '')}"):
        if raw in seen:
            continue
        seen.add(raw)
        item = analyze(raw, sender_domain=sender_domain)
        item["anchor_text"] = ""
        found.append(item)
    return found


def summarize(links: list[dict]) -> dict:
    kinds: dict[str, int] = {}
    signals: set[str] = set()
    for link in links:
        kinds[link["kind"]] = kinds.get(link["kind"], 0) + 1
        signals.update(link["signals"])
    return {"count": len(links), "kinds": kinds, "signals": sorted(signals),
            "tracked": sum(1 for link in links if link["tracking_removed"])}


def expand(url: str, *, max_hops: int = 5, timeout: float = 4.0) -> dict:
    """follow the chain for real. opt-in, because it tells the sender you opened the mail."""
    hops, current, signals = [], url, []
    seen = set()
    opener = urllib.request.build_opener(_NoRedirect)
    for _ in range(max_hops):
        if current in seen:
            signals.append("redirect_loop")
            break
        seen.add(current)
        request = urllib.request.Request(current, method="HEAD", headers={
            "User-Agent": "postage-link-expander/1.0", "Accept": "*/*"})
        try:
            opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            location = exc.headers.get("Location")
            hops.append({"url": current, "status": exc.code, "to": location})
            if not location:
                break
            current = urllib.parse.urljoin(current, location)
            continue
        except Exception as exc:                 # noqa: BLE001 - any network failure is one answer
            signals.append(f"unreachable:{type(exc).__name__}")
            break
        hops.append({"url": current, "status": 200, "to": None})
        break
    final = analyze(current)
    final["hops"] = hops
    final["signals"] = sorted(set(final["signals"] + signals))
    return final


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """a redirect is the answer here, so urllib must not follow it for us."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):   # noqa: D102
        return None
