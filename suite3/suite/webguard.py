"""Local lexical URL analysis. Never navigate, resolve DNS or retain URLs."""

import ipaddress
import json
import math
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

EXT = Path(__file__).resolve().parent / "extension"


def parse(value):
    text = value.strip()
    if not text or len(text) > 8192 or re.search(r"[\x00-\x20\\\x7f]", text):
        raise ValueError("Adresse vide, trop longue ou ambiguë.")
    if "://" not in text:
        text = "https://" + text
    try:
        parts = urlsplit(text)
        if (
            parts.scheme not in ("http", "https")
            or not parts.hostname
            or parts.port == 0
        ):
            raise ValueError
        host = parts.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except (ValueError, UnicodeError):
        raise ValueError("Adresse HTTP ou HTTPS invalide.") from None
    try:
        ipaddress.ip_address(host)
        ip = True
    except ValueError:
        ip = False
        if (
            len(host) > 253
            or "." not in host
            or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
                for s in host.split(".")
            )
            or host.split(".")[-1].isdigit()
        ):
            raise ValueError("Nom de domaine invalide.")
    return host, ip, parts


def vector(host):
    host = host.removeprefix("www.")
    words = host.split(".")
    n = len(host)
    digits = sum(c.isdigit() for c in host)
    return [
        n,
        len(words),
        len(words[-1]),
        max(map(len, words)),
        len(words[-2]),
        digits,
        math.floor(100 * digits / n + 0.5),
        host.count("-"),
        len(set(host)),
        sum(c in "aeiou" for c in host),
        max(map(len, re.findall("[0-9]+", host)), default=0),
    ]


@lru_cache(maxsize=1)
def model():
    return json.loads((EXT / "domain.json").read_text())


def score(host):
    return score_trees(host, model()["trees"])


def score_trees(host, trees):
    values = vector(host)
    total = 0
    for node in trees:
        while isinstance(node, list):
            node = node[2] if values[node[0]] <= node[1] else node[3]
        total += node
    return 1 / (1 + math.exp(-total))


def analyse(text):
    host, ip, parts = parse(text)
    flags = []
    if "@" in parts.netloc:
        flags.append("Identifiant avant le domaine")
    if ip:
        flags.append("Adresse IP directe")
    if "xn--" in host:
        flags.append("Nom internationalisé à vérifier")
    if parts.scheme == "http":
        flags.append("Connexion HTTP non chiffrée")
    if len(parts.path) + len(parts.query) > 200:
        flags.append("Chemin ou paramètres très longs")
    if re.search(r"https?%3a|https?://", parts.query, re.IGNORECASE):
        flags.append("Autre adresse dans les paramètres")
    if not ip and score(host) >= model()["threshold"]:
        flags.append("Profil de domaine atypique selon le modèle")
    return host, flags
