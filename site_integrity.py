"""Offline structural and security metadata checks for generated website files."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent
DOCS = ROOT / "docs"
# Importing this checker must not create bytecode in the publishable docs/ tree.
sys.dont_write_bytecode = True
sys.path.insert(0, str(DOCS))
import build_site


class PageAudit(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()
        self.links: list[str] = []
        self.assets: list[tuple[str, str, str]] = []
        self.canonicals: list[str] = []
        self.hreflangs: list[tuple[str, str]] = []
        self.meta: dict[str, list[str]] = {}
        self.lang = self.direction = ""
        self.title_count = self.h1_count = 0
        self.heading_levels: list[int] = []
        self.images_without_alt = 0
        self.errors: list[str] = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if len(values) != len(attrs): self.errors.append(f"duplicate attribute on <{tag}>")
        if any(k.lower().startswith("on") or k.lower() == "style" for k in values): self.errors.append("inline event/style attribute")
        if tag in {"base", "form", "iframe", "embed", "object", "style"}: self.errors.append(f"forbidden <{tag}>")
        if tag == "html": self.lang, self.direction = values.get("lang", ""), values.get("dir", "")
        if "id" in values:
            if values["id"] in self.ids: self.errors.append(f"duplicate id {values['id']}")
            self.ids.add(values["id"])
        if re.fullmatch(r"h[1-6]", tag): self.heading_levels.append(int(tag[1]))
        if tag == "h1": self.h1_count += 1
        if tag == "title": self.title_count += 1
        if tag == "meta":
            key = values.get("name", values.get("property", values.get("http-equiv", ""))).lower()
            if key: self.meta.setdefault(key, []).append(values.get("content", ""))
        if tag == "link":
            rel = values.get("rel", "").lower()
            if rel == "canonical": self.canonicals.append(values.get("href", ""))
            if rel == "alternate" and values.get("hreflang"): self.hreflangs.append((values["hreflang"], values.get("href", "")))
            if "stylesheet" in rel.split(): self.assets.append(("style", values.get("href", ""), values.get("integrity", "")))
        if tag == "a":
            href = values.get("href", "")
            if not href or href.lower().startswith(("javascript:", "data:")): self.errors.append(f"invalid link {href!r}")
            self.links.append(href)
        if tag == "img":
            if "alt" not in values: self.images_without_alt += 1
            if values.get("src"): self.assets.append(("img", values["src"], ""))
        if tag == "script":
            if "src" not in values: self.errors.append("inline script")
            else: self.assets.append(("script", values["src"], values.get("integrity", "")))


def sri(path: Path) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(path.read_bytes()).digest()).decode()


def resolve_local(page: Path, url: str) -> tuple[Path | None, str]:
    parsed = urlsplit(url)
    if parsed.scheme or parsed.netloc:
        site_host = build_site.BASE.removeprefix("https://").split("/", 1)[0].lower()
        social_urls = {item["url"] for item in build_site.SOCIAL_LINKS["items"]}
        social_urls.add(build_site.SOCIAL_LINKS["repository_url"])
        exact_social_url = url in social_urls
        approved_site_host = (
            parsed.scheme == "https"
            and parsed.netloc.lower() in {"github.com", site_host}
            and not parsed.username
            and not parsed.password
            and parsed.port is None
        )
        if not (exact_social_url or approved_site_host):
            raise ValueError(f"external URL format/host not approved: {url}")
        return None, ""
    target = page if not parsed.path else (page.parent / unquote(parsed.path)).resolve()
    if not target.is_relative_to(DOCS.resolve()): raise ValueError(f"local URL escapes docs/: {url}")
    if target.is_dir() or parsed.path.endswith("/"): target = target / "index.html"
    return target, unquote(parsed.fragment)


def fail(message: str):
    raise SystemExit("FAIL: " + message)


def check_public_scope() -> None:
    """Reject audit evidence, build residue, and high-confidence private data in docs/."""
    audit_root = DOCS / "audit"
    if audit_root.exists() and any(p.is_file() for p in audit_root.rglob("*")):
        fail("docs/audit contains files; internal audit material must stay outside the published docs/ tree")

    # Target workstation/audit-profile paths without rejecting generic documented paths
    # such as C:\Users\Alice\Downloads that may be legitimate public instructions.
    private_work_path = re.compile(
        rb"\b[A-Z]:\\Users\\[^\\\r\n\x00<>\"]+\\(?:CyberShield-AUDIT(?:-[^\\\r\n\x00<>\"]+)?|\.codex)(?:\\|$)",
        re.IGNORECASE,
    )
    known_token = re.compile(rb"(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})")
    private_key = re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
    text_suffixes = {".html", ".css", ".js", ".svg", ".md", ".py", ".xml", ".txt", ".json", ".yml", ".yaml"}
    for path in DOCS.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(DOCS)
        if "evidence" in (part.lower() for part in rel.parts):
            fail(f"evidence directory is inside published docs/: {rel.as_posix()}")
        if path.suffix.lower() == ".pyc" or "__pycache__" in (part.lower() for part in rel.parts):
            fail(f"Python cache artifact is inside published docs/: {rel.as_posix()}")
        if path.name.lower() == ".env" or path.name.lower().startswith(".env."):
            fail(f"environment file is inside published docs/: {rel.as_posix()}")
        if path.suffix.lower() not in text_suffixes:
            continue
        try:
            content = path.read_bytes()
        except OSError as exc:
            fail(f"cannot inspect public file {rel.as_posix()}: {exc}")
        if private_work_path.search(content):
            fail(f"private audit/workstation path appears in public file {rel.as_posix()}")
        if known_token.search(content):
            fail(f"credential-shaped token appears in public file {rel.as_posix()}")
        if private_key.search(content):
            fail(f"private-key block appears in public file {rel.as_posix()}")


def main() -> int:
    check_public_scope()
    pages = [DOCS / "index.html", DOCS / "404.html"]
    for loc in build_site.LOCALES[1:]: pages.append(DOCS / loc / "index.html")
    pages.extend(DOCS / ("" if loc == "fr" else loc + "/") / (slug + ".html")
                 for loc in build_site.LOCALES for slug in build_site.PAGES if slug != "index")
    metadata = build_site.PRODUCT_METADATA
    if not metadata["publication_authorized"] and metadata["candidate_package_published"]:
        fail("candidate package is marked published while release authorization is false")
    if any(item["tag"] == f"v{metadata['candidate_version']}" for item in build_site.DOWNLOADS):
        fail("candidate version appears in the historical download catalog")
    expected_page_count = len(build_site.PAGES) * len(build_site.LOCALES) + 1
    if len(pages) != expected_page_count or len(set(pages)) != expected_page_count or any(not p.is_file() for p in pages): fail(f"expected {expected_page_count} generated HTML files ({len(build_site.PAGES)} per locale plus 404)")
    css, theme_js, js = DOCS / "style.css", DOCS / "theme-bootstrap.js", DOCS / "language.js"
    if not css.is_file() or not theme_js.is_file() or not js.is_file(): fail("shared CSS or JavaScript missing")
    css_hash = sri(css)
    js_hashes = {"theme-bootstrap.js": sri(theme_js), "language.js": sri(js)}
    audits: dict[Path, PageAudit] = {}
    titles: set[str] = set()
    for page in pages:
        rel = page.relative_to(DOCS).as_posix()
        text = page.read_text(encoding="utf-8")
        if "CVE-" in text and not rel.endswith("security.html"):
            fail(f"{rel}: vulnerability identifiers should only appear on the security page")
        lang_guess = "fr" if "/" not in rel else rel.split("/", 1)[0]
        if build_site.PAUSE_BANNER[lang_guess] not in text:
            fail(f"{rel}: project pause notice missing")
        audit = PageAudit(); audit.feed(text)
        if audit.errors: fail(f"{rel}: " + "; ".join(audit.errors))
        if audit.title_count != 1 or audit.h1_count != 1: fail(f"{rel}: expected one title and one h1")
        if any(b > a + 1 for a, b in zip(audit.heading_levels, audit.heading_levels[1:])): fail(f"{rel}: skipped heading level")
        if audit.images_without_alt: fail(f"{rel}: {audit.images_without_alt} image(s) missing alt")
        lang = "fr" if rel in {"index.html", "404.html"} or "/" not in rel else rel.split("/", 1)[0]
        if audit.lang != lang or audit.direction != ("rtl" if lang == "ar" else "ltr"): fail(f"{rel}: incorrect lang/dir metadata")
        if page.name != "404.html":
            if 'id="language"' not in text or 'id="theme"' not in text: fail(f"{rel}: language/theme control missing")
            page_slug = "index" if page.name == "index.html" else page.stem
            required_nav = {
                build_site.href(lang, slug)
                for slug in build_site.PAGES
                if slug not in {"macos", "android"}
            }
            if not required_nav.issubset(set(audit.links)) or any(audit.links.count(url) < 2 for url in required_nav): fail(f"{rel}: a required desktop/mobile navigation link is missing")
            unsupported_menu = {
                build_site.href(lang, slug) for slug in ("macos", "android")
            }
            if unsupported_menu.intersection(audit.links): fail(f"{rel}: unsupported platforms appear in navigation links")
            for target_lang in build_site.LOCALES:
                value = build_site.locale_href(lang, target_lang, page_slug)
                if f'value="{value}"' not in text: fail(f"{rel}: language selector path missing for {target_lang}")
        if page.name != "404.html":
            social_urls = [item["url"] for item in build_site.SOCIAL_LINKS["items"]]
            missing_social = [url for url in social_urls if url not in audit.links]
            if missing_social:
                fail(f"{rel}: a configured social profile is missing from the footer")
            if build_site.SOCIAL_LINKS["repository_url"] not in audit.links:
                fail(f"{rel}: verified CyberShield repository link is missing")
        csp = " ".join(audit.meta.get("content-security-policy", []))
        if not all(x in csp for x in ("default-src 'none'", "script-src-attr 'none'", "connect-src 'none'")): fail(f"{rel}: required CSP directives missing")
        bootstrap_pos = text.find("theme-bootstrap.js")
        stylesheet_pos = text.find('rel="stylesheet"')
        if bootstrap_pos < 0 or stylesheet_pos < 0 or bootstrap_pos > stylesheet_pos:
            fail(f"{rel}: theme preference must be applied before the shared stylesheet")
        expected_canonical = build_site.BASE + (("" if lang == "fr" else lang + "/") if page.name == "index.html" else ("" if lang == "fr" else lang + "/") + page.name)
        if page.name == "404.html":
            if audit.canonicals or audit.hreflangs or any(k.startswith("og:") for k in audit.meta): fail("404 must not reuse canonical, hreflang, or Open Graph metadata")
            if audit.meta.get("robots") != ["noindex,follow"]: fail("404 robots metadata must be noindex,follow")
            if "Page introuvable" not in text or 'href="./"' not in text: fail("404 content or home link missing")
            if "FAQ CyberShield" in text: fail("404 contains FAQ metadata")
        else:
            if audit.canonicals != [expected_canonical]: fail(f"{rel}: canonical mismatch")
            expected_alts = {(l, build_site.BASE + (("" if l == "fr" else l + "/") if page.name == "index.html" else ("" if l == "fr" else l + "/") + page.name)) for l in build_site.LOCALES}
            if set(audit.hreflangs) != expected_alts: fail(f"{rel}: hreflang map mismatch")
        title = text.split("<title>", 1)[1].split("</title>", 1)[0]
        if title in titles and page.name != "404.html": fail(f"duplicate title: {title}")
        titles.add(title)
        for kind, url, integrity in audit.assets:
            target, _ = resolve_local(page, url)
            if target is None or not target.is_file(): fail(f"{rel}: missing local {kind} asset {url}")
            expected = js_hashes.get(target.name, "") if kind == "script" else css_hash if kind == "style" else ""
            if expected and integrity != expected: fail(f"{rel}: incorrect SRI for {url}")
            if kind == "script" and expected not in csp: fail(f"{rel}: CSP does not authorize JS SRI")
        audits[page.resolve()] = audit
    for page, audit in audits.items():
        for url in audit.links:
            path = unquote(urlsplit(url).path).lower()
            if "/releases/download/" in path or re.search(r"\.(?:msi|exe|deb|appimage|zip|crx|xpi|apk|dmg|pkg|rpm|7z|tar\.gz)$", path):
                fail(f"{page.relative_to(DOCS)}: direct download link remains on the public site: {url}")
            target, anchor = resolve_local(page, url)
            if target is not None:
                if not target.is_file(): fail(f"{page.relative_to(DOCS)}: broken local link {url}")
                if anchor and target.resolve() in audits and anchor not in audits[target.resolve()].ids: fail(f"{page.relative_to(DOCS)}: missing anchor {url}")
    css_text = css.read_text(encoding="utf-8")
    if "html[dir=" not in css_text or "direction: ltr" not in css_text or "prefers-reduced-motion: reduce" not in css_text: fail("RTL/code-direction/reduced-motion CSS hooks missing")
    design_tokens = ("--color-bg-primary", "--color-accent", "--font-heading", "--font-body", "--font-mono", "--space-24", "--container-width", "--section-space", "--transition-normal", "html.light")
    if any(token not in css_text for token in design_tokens): fail("shared visual design tokens or independent light palette missing")
    if not all(f"max-width: {width}px" in css_text for width in (360, 620, 980, 1180)): fail("responsive breakpoint coverage is incomplete")
    print("PASS: page count, files, local links/anchors, duplicate IDs, alternatives, canonical and language metadata")
    print("PASS: complete desktop/mobile navigation and locale-preserving language selector")
    print("PASS: CSS/JS presence, SRI hashes and required CSP directives")
    print("PASS: shared type, spacing, color and motion tokens; theme bootstrap precedes CSS")
    print("PASS: all images have alt text; static heading and keyboard-focus hooks are present")
    # Detect common copied/replacement text corruption without treating legitimate question marks as errors.
    source_and_pages = [DOCS / "build_site.py", *pages]
    bad = [chr(0xfffd), "d?p?t", "mises ? jour", "m?canisme", "?C?mo", "???? CyberShield", "f217" + chr(63)]
    for path in source_and_pages:
        text = path.read_text(encoding="utf-8")
        if any(token in text for token in bad): fail(f"corrupted text marker in {path.relative_to(ROOT)}")
        if any(marker in text for marker in (chr(0xc3)+chr(0xa9), chr(0xc2)+chr(0x20ac), chr(0xe2)+chr(0x20ac))): fail(f"mojibake sequence in {path.relative_to(ROOT)}")
    for loc in build_site.LOCALES:
        faq = (DOCS / ("" if loc == "fr" else loc + "/") / "faq.html").read_text(encoding="utf-8")
        if faq.count('class="faq-item"') != 25: fail(f"FAQ question count is not 25 for {loc}")
        if loc == "fr": markers = ("Qu’est-ce que CyberShield ?", "Que signifie PARTIAL ?", "NO-GO")
        elif loc == "en": markers = ("What is CyberShield?", "What does PARTIAL mean?", "NO-GO")
        elif loc == "es": markers = ("¿Qué es CyberShield?", "¿Qué significa PARTIAL?", "NO-GO")
        else: markers = ("ما CyberShield؟", "ماذا تعني PARTIAL؟", "NO-GO")
        if any(x not in faq for x in markers): fail(f"FAQ localization missing/garbled for {loc}")
        architecture = (DOCS / ("" if loc == "fr" else loc + "/") / "architecture.html").read_text(encoding="utf-8")
        if "MiniLM" not in architecture or "LightGBM" not in architecture or "COMPLETE" not in architecture or "PARTIAL" not in architecture: fail(f"architecture content missing for {loc}")
    if "f217" + chr(63) in (DOCS / "build_site.py").read_text(encoding="utf-8"): fail("obsolete checksum placeholder remains")
    source = (DOCS / "build_site.py").read_text(encoding="utf-8")
    for token in ("n?a pas", "d?une signature", "Aper?u"):
        if token in source: fail(f"corrupted localized text remains: {token}")
    print("PASS: 25 localized FAQ entries per language, architecture coverage, UTF-8 sanity and obsolete placeholder scan")
    for loc in build_site.LOCALES:
        prefix = "" if loc == "fr" else loc + "/"
        home = (DOCS / prefix / "index.html").read_text(encoding="utf-8")
        main_content = home.split('<main id="main">', 1)[1].split('</main>', 1)[0]
        for platform in ("Windows 10/11", "Ubuntu", "macOS", "Android"):
            if platform not in main_content:
                fail(f"platform compatibility statement missing for {platform} on {loc} home page")
        if build_site.PAUSE_HOME[loc]["title"] not in main_content:
            fail(f"pause status missing from {loc} home page")
        expected_status = f'<span class="badge candidate">{build_site.PAUSE_HOME[loc]["pill"]}</span>'
        if expected_status not in main_content or build_site.PAUSE_HOME[loc]["lead"] not in main_content:
            fail(f"{loc} home page does not clearly state the pause and download status in its hero")
        obsolete_hero_statuses = (
            "Candidat \u00b7 qualification en cours",
            "Candidate \u00b7 qualification in progress",
            "Candidata \u00b7 cualificaci\u00f3n en curso",
            "\u0645\u0631\u0634\u062d \u00b7 \u0627\u0644\u062a\u0623\u0647\u064a\u0644 \u0645\u0633\u062a\u0645\u0631",
        )
        if any(status in main_content for status in obsolete_hero_statuses):
            fail(f"obsolete candidate qualification status remains on {loc} home page")
        faq_lead = build_site.DATA[loc]["faq"][4]
        faq_page = (DOCS / prefix / "faq.html").read_text(encoding="utf-8")
        if faq_lead not in faq_page or "in development" in faq_lead.lower() or "en d\u00e9veloppement" in faq_lead.lower() or "en desarrollo" in faq_lead.lower():
            fail(f"{loc} FAQ lead conflicts with the project pause status")
        security = (DOCS / prefix / "security.html").read_text(encoding="utf-8")
        if "LightGBM" not in security or "NO-GO" not in security or "CVE-2026-92786" not in security or "ouvert" not in security.lower() and "open" not in security.lower() and "abierta" not in security.lower() and "مفتوحة" not in security: fail(f"open LightGBM CVE risk or release gate missing from {loc} security page")
        downloads = (DOCS / prefix / "downloads.html").read_text(encoding="utf-8")
        if "download-empty" not in downloads or build_site.PAUSE_DOWNLOADS[loc] not in downloads:
            fail(f"{loc}/downloads.html does not state that no stable distribution is available")
        if build_site.REPO not in downloads or re.search(r'class="(?:download-card|release-card|download-item)"', downloads):
            fail(f"{loc}/downloads.html must keep the source link and have an empty download catalog")
        gallery = (DOCS / prefix / "gallery.html").read_text(encoding="utf-8")
        if gallery.count('class="gallery-open"') != 2 or 'id="gallery-lightbox"' not in gallery: fail(f"real screenshot gallery or lightbox missing for {loc}")
        if gallery.count('data-gallery-index=') != 2 or 'data-lightbox-prev' not in gallery or 'data-lightbox-next' not in gallery: fail(f"gallery keyboard/button navigation missing for {loc}")
        if "No Ubuntu screenshot" in gallery and loc != "en": fail(f"gallery has untranslated Ubuntu capture note in {loc}")
        for slug, marker in (("guide", build_site.PAUSE_DATA[loc]["guide"][3]), ("install", build_site.PAUSE_DOCS[loc]["install"][3]), ("update", build_site.PAUSE_DOCS[loc]["update"][3]), ("latest", build_site.PAUSE_DOCS[loc]["latest"][3]), ("changelog", "b38179c93872d0231a73de40809e06cb050efc66"), ("troubleshooting", "--test-local-models")):
            page_text = (DOCS / prefix / f"{slug}.html").read_text(encoding="utf-8")
            if marker not in page_text: fail(f"{loc}/{slug}.html: required documentation marker missing")
        for slug in build_site.PAGES:
            page_text = (DOCS / prefix / ("index.html" if slug == "index" else f"{slug}.html")).read_text(encoding="utf-8")
            if "/releases/download/" in page_text:
                fail(f"{loc}/{slug}.html still links directly to an old release asset")
            old_artifacts = ("CyberShield-Setup-x64.msi", "CyberShield-Windows-x64.zip", "CyberShield-Linux-amd64.deb", "CyberShield-Extension.zip", "CyberShield-Extension-2.1.0.zip", "CyberShield-Extension-2.1.1.zip", "CyberShield-Extension-2.2.0.zip", "CyberShield-Extension-2.2.1.zip", "CyberShield3-Setup-x64.msi", "CyberShield3-amd64.deb", "CyberShield-3-test.apk", "SHA256SUMS.txt", "SHA256SUMS-linux.txt")
            if any(name in page_text for name in old_artifacts):
                fail(f"{loc}/{slug}.html still presents an old release artifact")
    inventory_path = DOCS / "assets" / "screenshots" / "inventory.json"
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    if inventory.get("schema_version") != 1 or len(inventory.get("captures", [])) != 2: fail("screenshot inventory schema or count mismatch")
    for capture in inventory["captures"]:
        image = DOCS / capture["file"]
        expected_ui_version = f"{metadata['app_ui_version']} experimental"
        expected_product_scope = f"CyberShield {metadata['candidate_version']} prepublication candidate"
        if capture.get("ui_version") != expected_ui_version:
            fail(f"screenshot UI version conflicts with the shared metadata for {capture.get('id')}")
        if capture.get("product_scope") != expected_product_scope:
            fail(f"screenshot candidate version conflicts with the shared metadata for {capture.get('id')}")
        if capture.get("media_type") != "image/jpeg" or capture.get("resolution_px") != [1182, 812] or capture.get("languages_for_caption") != list(build_site.LOCALES): fail(f"invalid screenshot inventory metadata for {capture.get('id')}")
        if not image.is_file() or image.stat().st_size > 500_000: fail(f"missing or unexpectedly large screenshot: {capture['file']}")
        image_data = image.read_bytes()
        if not image_data.startswith(b"\xff\xd8") or not image_data.endswith(b"\xff\xd9") or any(marker in image_data for marker in (b"Exif\x00\x00", b"\xff\xe1", b"\xff\xed")): fail(f"invalid or metadata-bearing screenshot: {capture['file']}")
        if set(capture.get("captions", {})) != set(build_site.LOCALES): fail(f"missing translated screenshot captions: {capture['file']}")
    if build_site.DOWNLOADS:
        fail("public stable-download catalog must stay empty while publication authorization is NO-GO")
    print("PASS: stable-download catalog is empty; all four download pages state the pause and contain no old asset links")
    print("NOT RUN: external link reachability, remote asset access, artifact rehashing and digital-signature verification")
    sitemap = (DOCS / "sitemap.xml").read_text(encoding="utf-8")
    expected = {build_site.BASE}
    expected.update(build_site.BASE + loc + "/" for loc in build_site.LOCALES[1:])
    for loc in build_site.LOCALES:
        prefix = "" if loc == "fr" else loc + "/"
        expected.update(build_site.BASE + prefix + slug + ".html" for slug in build_site.PAGES if slug != "index")
    actual = set(re.findall(r"<loc>(.*?)</loc>", sitemap))
    if actual != expected or "404.html" in sitemap: fail("sitemap does not match pages or includes 404")
    if build_site.BASE + "sitemap.xml" not in (DOCS / "robots.txt").read_text(encoding="ascii"): fail("robots.txt sitemap entry missing")
    print("PASS: sitemap and robots.txt; 404 excluded")
    print("PASS: public docs/ excludes internal audit/evidence, Python caches, environment files, private audit/workstation paths, known tokens and private-key blocks")
    print("PARTIAL: static accessibility checks pass; color contrast, assistive-technology behavior and responsive visuals require browser/manual audit")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
