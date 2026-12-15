"""Static analysis of a link. Never opens the page and never touches the network.

analyze_url() optionally accepts facts gathered elsewhere (redirect chain, domain
age, "a hop pointed at a non-public address") so the same scoring works offline
and in live mode.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import ParseResult, urlparse

from cloudpath.i18n import pick

from .brands import BRANDS

SUSPICIOUS_TLDS = {"xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "icu", "buzz", "rest", "cfd", "sbs"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at"}
KEYWORDS = ("login", "signin", "sign-in", "verify", "secure", "account", "update", "password", "auth", "wallet")
MULTI_SUFFIXES = {"co.uk", "org.uk", "com.au", "com.tr", "gov.tr", "edu.tr",
                  "com.az", "gov.az", "edu.az", "org.az", "net.az"}
LEET = str.maketrans("01345", "oleas")

DANGER, SUSPICIOUS = 60, 30


def parse(url: str) -> ParseResult:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(pick(
            "Link http:// və ya https:// ilə başlamalı və düzgün ünvan olmalıdır.",
            "The link must start with http:// or https:// and be a valid address.",
        ))
    try:
        parsed.port
    except ValueError:
        raise ValueError(pick("Linkdəki port səhvdir.", "The port in the link is invalid.")) from None
    return parsed


def registrable(host: str) -> str:
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def as_ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def defang(url: str) -> str:
    p = urlparse(url.strip())
    userinfo = p.netloc.rpartition("@")[0]
    host = (p.hostname or "").replace(".", "[.]")
    port = f":{p.port}" if p.port else ""
    query = f"?{p.query}" if p.query else ""
    return f"{p.scheme.replace('http', 'hxxp')}://{userinfo + '@' if userinfo else ''}{host}{port}{p.path}{query}"


def _lev(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def brand_match(host: str) -> str | None:
    """Name of the brand this host imitates, or None (official domains never match)."""
    reg = registrable(host)
    tokens = [t for t in re.split(r"[-.]", host) if t]
    for brand in BRANDS:
        if reg in brand["official"]:
            continue
        for token in tokens:
            norm = token.translate(LEET).replace("rn", "m")
            for kw in brand["keywords"]:
                if norm == kw or (len(kw) >= 5 and (norm.startswith(kw) or _lev(norm, kw) <= 1)):
                    return brand["name"]
    return None


def _hop_status(i: int, chain: list[str], origin: str, score: int) -> str:
    if i == len(chain) - 1 and len(chain) > 1:
        return "bad" if score >= DANGER else ("warn" if score >= SUSPICIOUS else "ok")
    host = urlparse(chain[i]).hostname or ""
    return "ok" if registrable(host) == origin else "warn"


def analyze_url(url: str, *, chain: list[str] | None = None,
                domain_age_days: int | None = None, blocked: bool = False) -> dict:
    p = parse(url)
    host = p.hostname
    ip = as_ip(host)
    labels = host.split(".")
    reg = host if ip else registrable(host)

    score = 0
    reasons: list[str] = []
    struct: list[tuple[str, bool]] = []  # (text, severe)

    if ip:
        score += 40
        struct.append((pick("ünvan ad yox, IP rəqəmləridir", "the address is an IP, not a name"), True))
    if "@" in p.netloc:
        score += 30
        struct.append((pick("ünvanda «@» işarəsi var, əsl sayt gizlədilir",
                            "the address contains '@' hiding the real site"), True))
    if any(label.startswith("xn--") for label in labels):
        score += 30
        struct.append((pick("ünvanda oxşar görünən xüsusi simvollar var (punycode)",
                            "the address contains look-alike special characters (punycode)"), True))
    if not ip and labels[-1] in SUSPICIOUS_TLDS:
        score += 10
        struct.append((pick(f"«.{labels[-1]}» şəkilçisi saxta saytlarda tez-tez işlənir",
                            f"the '.{labels[-1]}' suffix is frequently used by fake sites"), False))
    if reg in SHORTENERS:
        score += 30  # destination is hidden, so offline we can never call a shortener safe
        struct.append((pick("link qısaldıcıdır, əsl ünvan gizlədilir və offline yoxlanıla bilmir",
                            "the link is a shortener: the real address is hidden and cannot be checked offline"), False))
    if p.scheme == "http":
        score += 10
        struct.append((pick("bağlantı şifrələnməyib (http)", "the connection is not encrypted (http)"), False))
    subs = [] if ip else [s for s in labels[: len(labels) - len(reg.split("."))] if s != "www"]
    if len(subs) >= 3 or host.count("-") >= 3:
        score += 10
        struct.append((pick("ünvan qeyri-adi dərəcədə uzun və mürəkkəbdir",
                            "the address is unusually long and complex"), False))
    haystack = (host + p.path).lower()
    word = next((k for k in KEYWORDS if k in haystack), None)
    if word:
        score += 10
        struct.append((pick(f"ünvanda «{word}» kimi giriş sözü var",
                            f"the address contains the keyword '{word}'"), False))
    reasons += [text for text, _ in struct]

    brand = None if ip else brand_match(host)
    if brand:
        score += 45
        reasons.insert(0, pick(f"«{brand}» brendini təqlid edir, amma onun rəsmi domeni deyil",
                               f"imitates the '{brand}' brand but is not its official domain"))

    if domain_age_days is not None and domain_age_days < 90:
        score += 35 if domain_age_days < 30 else 20
        reasons.append(pick(f"domen cəmi {domain_age_days} gün əvvəl yaradılıb",
                            f"the domain was registered only {domain_age_days} days ago"))

    private_static = bool(ip and not ip.is_global)
    if blocked or private_static:
        score += 50
        reasons.append(pick("link daxili/qeyri-ictimai şəbəkə ünvanına çıxır",
                            "the link points to an internal/non-public network address"))

    hops = len(chain) - 1 if chain else 0
    if hops >= 3:
        score += 10
        reasons.append(pick(f"link {hops} dəfə yönləndirilir", f"the link redirects {hops} times"))

    score = min(100, score)
    verdict = "danger" if score >= DANGER else ("suspicious" if score >= SUSPICIOUS else "safe")

    # Checklist shown in the UI
    checks = []
    if chain is None:
        checks.append({"label": pick("Yönləndirmə zənciri: yoxlanmadı (offline rejim)",
                                    "Redirect chain: not checked (offline mode)"), "status": "skip"})
    else:
        text = pick("yönləndirmə yoxdur", "no redirects") if hops == 0 else pick(f"{hops} sıçrayış", f"{hops} hops")
        checks.append({"label": pick(f"Yönləndirmə zənciri: {text}", f"Redirect chain: {text}"),
                       "status": "ok" if hops <= 1 else ("warn" if hops < 4 else "bad")})
    if domain_age_days is None:
        checks.append({"label": pick("Domen yaşı: məlum deyil (offline rejim və ya sorğu uğursuz)",
                                    "Domain age: unknown (offline mode or request failed)"), "status": "skip"})
    else:
        status = "bad" if domain_age_days < 30 else ("warn" if domain_age_days < 90 else "ok")
        checks.append({"label": pick(f"Domen yaşı: {domain_age_days} gün əvvəl yaradılıb",
                                    f"Domain age: registered {domain_age_days} days ago"), "status": status})
    if brand:
        checks.append({"label": pick(f"Brend təqlidi: «{brand}» brendinə bənzəyir, rəsmi domen deyil",
                                    f"Brand impersonation: looks like '{brand}' but is not the official domain"), "status": "bad"})
    else:
        checks.append({"label": pick("Brend təqlidi: aşkarlanmadı", "Brand impersonation: not detected"), "status": "ok"})
    if blocked or private_static:
        checks.append({"label": pick("Daxili IP-yə yönləndirmə: var (sorğu bloklandı)",
                                    "Redirect to internal IP: yes (request blocked)"), "status": "bad"})
    elif chain is not None:
        checks.append({"label": pick("Daxili IP-yə yönləndirmə: yoxdur", "Redirect to internal IP: none"), "status": "ok"})
    else:
        checks.append({"label": pick("Daxili IP-yə yönləndirmə: yoxlanmadı (offline rejim)",
                                    "Redirect to internal IP: not checked (offline mode)"), "status": "skip"})
    if struct:
        checks.append({"label": pick("Ünvan quruluşu: ", "Address structure: ") + "; ".join(t for t, _ in struct),
                       "status": "bad" if any(s for _, s in struct) else "warn"})
    else:
        checks.append({"label": pick("Ünvan quruluşu: şübhəli əlamət yoxdur", "Address structure: no suspicious signs"), "status": "ok"})

    if verdict == "safe":
        explanation = pick(
            "Güclü təhlükə əlaməti tapılmadı. Bu, linkin tam etibarlı olduğunu göstərmir: "
            "yalnız ünvanın quruluşu və bilinən əlamətlər yoxlanıb.",
            "No strong threat indicators found. This does not mean the link is fully "
            "trustworthy: only the address structure and known indicators were checked.",
        )
    elif verdict == "suspicious":
        explanation = pick(f"Link şübhəlidir: {'; '.join(reasons)}. Əmin olmayana qədər açmayın və parol daxil etməyin.",
                           f"The link is suspicious: {'; '.join(reasons)}. Do not open it or enter a password until you are sure.")
    else:
        explanation = pick(f"Bu link etibarlı görünmür: {'; '.join(reasons)}. "
                           "Səhifəni açmayın və heç bir məlumat daxil etməyin.",
                           f"This link does not look trustworthy: {'; '.join(reasons)}. "
                           "Do not open the page or enter any information.")

    chain_view = []
    if chain and len(chain) > 1:
        chain_view = [{"url": defang(u), "status": _hop_status(i, chain, reg, score)} for i, u in enumerate(chain)]

    return {
        "verdict": verdict,
        "score": score,
        "url_defanged": defang(url),
        "checks": checks,
        "explanation": explanation,
        "chain": chain_view,
    }
