"""Refresh trusted asset hashes with --write, or check all four locales in CI."""
import argparse
import base64
import hashlib
import re
from html.parser import HTMLParser
from pathlib import Path

DOCS = Path(__file__).resolve().parent / "docs"
REPO = "https://github.com/oussamaouchefounedim-spec/CyberShield"
FILES = ("language.js", "style.css")
PACKAGES = {"v0.4.0/" + n for n in (
    "CyberShield-Setup-x64.msi", "SHA256SUMS.txt",
)}
DOWNLOADS = {REPO + "/releases/download/" + name for name in PACKAGES}


def sri(name):
    raw = (DOCS / name).read_bytes()
    if b"\r" in raw:
        raise ValueError(f"{name} must use LF line endings")
    return "sha384-" + base64.b64encode(hashlib.sha384(raw).digest()).decode()


class Audit(HTMLParser):
    def __init__(self):
        super().__init__()
        self.packages = set()
        self.assets = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if len(values) != len(attrs) or any(k.startswith("on") or k == "style" for k in values):
            raise ValueError(f"Unexpected attributes on {tag}")
        if tag in {"base", "form", "iframe", "embed", "object", "style"}:
            raise ValueError(tag)
        if tag == "script" and values.get("type") != "application/ld+json":
            self.assets.append(values["src"])
        if tag == "link" and values.get("rel") == "stylesheet":
            self.assets.append(values["href"])
        if tag == "a":
            href = values["href"]
            if href in DOWNLOADS:
                self.packages.add(href)
            elif href not in {REPO, REPO + "/releases", REPO + "/releases/tag/v0.4.0",
                               REPO + "/tree/main/suite3",
                               REPO + "/blob/main/LICENSE", REPO.rsplit("/", 1)[0], REPO + "/issues",
                               "https://www.linkedin.com/in/oussama-ouchefoune-703275280/",
                               "https://www.instagram.com/ossamaouchefoun/",
                               "https://www.tiktok.com/@ouch_ouss"} and not re.fullmatch(
                r"(?:\./)?#[a-z]+|guide\.html(?:#read)?|\.\.?/(?:en/|ar/|es/|desk[0-3]\.png)?", href
            ):
                raise ValueError(f"Unexpected link {href}")


def secure(page):
    html = page.read_text(encoding="utf8")
    prefix = "./" if page.parent == DOCS else "../"
    hashes = {name: sri(name) for name in FILES}
    scripts = " ".join(f"'{hashes[name]}'" for name in FILES if name.endswith(".js"))
    policy = (f"default-src 'none'; script-src {scripts}; script-src-attr 'none'; "
              "style-src 'self'; img-src 'self'; base-uri 'none'; object-src 'none'; "
              "form-action 'none'; connect-src 'none'; frame-src 'none'; "
              "worker-src 'none'; upgrade-insecure-requests")
    meta = ('<meta charset="utf-8">\n'
            f'<meta http-equiv="Content-Security-Policy" content="{policy}">\n'
            '<meta name="referrer" content="no-referrer">\n'
            '<meta name="color-scheme" content="dark light">')
    html = re.sub(r'<meta charset="utf-8">.*?(?=<meta name="viewport")', meta, html, count=1, flags=re.S)
    expected = []
    for name, digest in hashes.items():
        url = prefix + name + "?v=" + hashlib.sha256((DOCS / name).read_bytes()).hexdigest()[:16]
        expected.append(url)
        pattern = r'((?:src|href)=")' + re.escape(prefix + name) + r'(?:\?v=[\w.-]+)?"(?: integrity="[^"]*")?'
        html = re.sub(pattern, lambda m: m[1]+url+'" integrity="'+digest+'"', html)
    audit = Audit()
    audit.feed(html)
    if audit.packages != (set() if page.name=="guide.html" else DOWNLOADS) or sorted(audit.assets) != sorted(expected) or meta not in html:
        raise ValueError(f"Missing package, security policy or asset in {page}")
    return html


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for locale in ("", "ar", "en", "es"):
      for name in ("index.html","guide.html"):
        path = DOCS / locale / name
        content = secure(path)
        if args.write:
            path.write_text(content, encoding="utf8")
        elif path.read_text(encoding="utf8") != content:
            raise SystemExit(f"Review changes and run python site_integrity.py --write for {path}")
    print("All locales verified")
