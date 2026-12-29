"""Shared domain, keyword, homoglyph, and brand constants for feature extraction."""

import json
import math
from collections import Counter
from pathlib import Path
from typing import Optional

SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login", "signin", "verify", "secure", "account", "banking", "update",
    "password", "credential", "auth", "confirm", "wallet", "support", "kyc",
    "free", "gift", "airdrop", "claim", "billing", "recover",
    "suspended", "unlock", "refund", "parcel", "redelivery", "invoice",
    "sso", "webmail", "portal", "alert", "helpdesk", "session", "reset",
    "ticket", "reward", "bonus", "netbanking", "validation", "security",
    "authenticate", "compromised", "locked", "reactivate", "overdue",
    "shipment", "customs", "tax",
)

KNOWN_SHORTENERS: frozenset[str] = frozenset({
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
    "is.gd", "v.gd", "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "adf.ly",
    "rb.gy", "lnkd.in", "youtu.be", "amzn.to", "fb.me", "g.co", "aka.ms", "s.id",
    "clck.ru", "x.co", "short.io", "bl.ink", "t.ly", "dub.sh", "shrtco.de",
    "qr.ae", "mcaf.ee", "tr.im", "wp.me", "po.st", "urlz.fr", "tiny.one",
    "soo.gd", "surl.li", "u.to", "zpr.io", "t2m.io", "short.gy", "bc.vc",
    "ouo.io", "gestyy.com", "linktr.ee", "l.facebook.com", "l.instagram.com",
    "lm.facebook.com", "j.mp", "q.gs", "url.ie",
})

SUSPICIOUS_TLDS: frozenset[str] = frozenset({
    "xyz", "top", "club", "info", "cc", "pw", "work", "loan", "site", "online",
    "vip", "click", "rest", "buzz", "gq", "ml", "cf", "tk", "ga",
    "icu", "cfd", "sbs", "quest", "monster", "cam", "bar", "su", "ru", "ws",
    "bid", "win", "review", "stream", "trade", "download", "racing", "party", "date", "faith",
})

ABUSED_DYNAMIC_OR_FREE_HOSTS: tuple[str, ...] = (
    "duckdns.org", "000webhostapp.com", "weeblysite.com", "square.site",
    "ngrok-free.app", "ngrok.io", "trycloudflare.com", "no-ip.org", "ddns.net",
    "ydns.eu", "lima-city.de", "xsph.ru", "cf-ipfs.com", "dweb.link",
)

ABUSED_PAAS_HOSTING_SUFFIXES: tuple[str, ...] = (
    "firebaseapp.com", "web.app", "pages.dev", "workers.dev", "herokuapp.com",
    "surge.sh", "glitch.me", "replit.app", "blogspot.com", "wixsite.com",
    "weebly.com", "godaddysites.com", "vercel.app", "netlify.app", "onrender.com", "fly.dev",
)

HIGH_RISK_PAAS_SUFFIXES: tuple[str, ...] = (
    "firebaseapp.com", "web.app", "workers.dev",
)

PHISHING_NGRAM_TOKENS: tuple[str, ...] = (
    "-login", "login-", "-verify", "verify-", "-secure", "secure-", "auth-",
    "-auth", "account-", "-account", "update-", "-update", ".com-", ".net-",
    "support-", "webscr", "signin-", "-signin", "cmd=", "session=",
)

CONFUSABLE_MAP: dict[str, str] = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "α": "a", "β": "b", "ο": "o", "ρ": "p", "ν": "v", "τ": "t", "ω": "w",
    "０": "0", "１": "1", "２": "2", "３": "3", "４": "4", "５": "5", "６": "6", "７": "7", "８": "8", "９": "9",
}

_BRAND_CACHE: dict[str, list[dict]] = {}


def calculate_shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string (bits per symbol), rounded to 4 decimals."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def load_brand_reference(config_path: Optional[str | Path] = None) -> list[dict]:
    """Load and cache brand_domains.json from workspace config/ or fallback defaults."""
    key = "__default__" if config_path is None else str(config_path)
    if key in _BRAND_CACHE:
        return _BRAND_CACHE[key]

    if config_path is None:
        resolved = Path(__file__).resolve().parent.parent / "config" / "brand_domains.json"
    else:
        resolved = Path(config_path)

    if resolved.exists():
        try:
            with resolved.open("r", encoding="utf-8") as f:
                brands = json.load(f).get("brands", [])
                _BRAND_CACHE[key] = brands
                return brands
        except Exception:
            pass

    fallback = [
        {"name": "PayPal", "domains": ["paypal.com"], "aliases": ["paypal", "pay-pal", "paypa1"]},
        {"name": "Google", "domains": ["google.com"], "aliases": ["google", "gmail"]},
        {"name": "Apple", "domains": ["apple.com", "icloud.com"], "aliases": ["apple", "icloud"]},
        {"name": "Microsoft", "domains": ["microsoft.com", "live.com"], "aliases": ["microsoft", "office365"]},
        {"name": "Amazon", "domains": ["amazon.com"], "aliases": ["amazon", "amazn"]},
        {"name": "Netflix", "domains": ["netflix.com"], "aliases": ["netflix"]},
        {"name": "Chase", "domains": ["chase.com"], "aliases": ["chase"]},
    ]
    _BRAND_CACHE[key] = fallback
    return fallback
