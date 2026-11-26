"""1Password Secret Keys: how to recognise one, and how kitscan shows one without revealing it.

The format comes from 1Password's Security Design white paper (section 3.2 and the "Dangerous bend" in 8.1):
a version ("A3"), a six-character Account ID, then 26 characters drawn from {2-9, A-H, J-N, P-T, V-Z}, written
A3-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX. 1Password's support page says the first eight characters (version
and Account ID) "are known to us"; the other 26 are the secret. kitscan shows only those first eight.
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import parse_qs, urlsplit

# The 31 characters the random part is drawn from: no 0, 1, I, O or U.
SECRET_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTVWXYZ"
_C = "[2-9A-HJ-NP-TV-Z]"
# Between groups: nothing, a hyphen (or a typographic dash), a space or a line break.
_SEP = "[-‐-―  \t\r\n]?"
KEY_RE = re.compile(
    rf"(?<![A-Z0-9])(A[3-9]){_SEP}([A-Z0-9]{{6}}){_SEP}({_C}{{6}}){_SEP}({_C}{{5}}){_SEP}"
    rf"({_C}{{5}}){_SEP}({_C}{{5}}){_SEP}({_C}{{5}})(?![A-Z0-9])",
    re.IGNORECASE)
# The Setup Code: the QR code on the kit encodes this link, and the kit's document properties repeat it as
# /OnePasswordURL. The team-account form carries the Secret Key in `key=`; the sso-account form has none.
SETUP_RE = re.compile(r"onepassword://[a-z-]+/add\?[^\s\"'<>()\\]+", re.IGNORECASE)


def find_keys(text: str) -> list[str]:
    """Every Secret Key in `text`, written the standard way (A3-XXXXXX-...), each once, in order."""
    found: list[str] = []
    for m in KEY_RE.finditer(text or ""):
        key = "-".join(g.upper() for g in m.groups())
        if key not in found:
            found.append(key)
    return found


def setup_links(text: str) -> tuple[int, list[str]]:
    """How many different Setup Code links `text` holds, and the Secret Keys inside them."""
    links, keys = set(), []
    for m in SETUP_RE.finditer(text or ""):
        links.add(m.group(0))
        for value in parse_qs(urlsplit(m.group(0)).query).get("key", []):
            for key in find_keys(value):
                if key not in keys:
                    keys.append(key)
    return len(links), keys


def account_id(key: str) -> str:
    return key.split("-")[1]


def mask(key: str, hide_id: bool = False) -> str:
    """A3-ABC123-******-*****-*****-*****-*****: the version and Account ID, never the secret part."""
    parts = key.split("-")
    head = [parts[0], "*" * len(parts[1]) if hide_id else parts[1]]
    return "-".join(head + ["*" * len(p) for p in parts[2:]])


def fingerprint(key: str) -> str:
    """Ten hex digits of SHA-256: enough to tell two copies apart, useless for guessing a 128-bit secret."""
    return hashlib.sha256(key.encode("ascii")).hexdigest()[:10]
