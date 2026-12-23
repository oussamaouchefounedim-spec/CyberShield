"""Bounded offline .eml inspection. Never renders HTML or opens attachments."""

import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

from webguard import analyse

LIMIT = 5 * 1024 * 1024
LINK = re.compile(r"https?://[^\s<>\"']{1,8193}", re.IGNORECASE)


class Body(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.text = []
        self.active = None

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = dict(attrs).get("href") or ""
            if (
                href.lower().startswith(("http://", "https://"))
                and len(self.links) < 51
            ):
                self.links.append([href, ""])
                self.active = self.links[-1]

    def handle_endtag(self, tag):
        if tag == "a":
            self.active = None

    def handle_data(self, data):
        self.text.append(data)
        if self.active is not None:
            self.active[1] = (self.active[1] + data)[:512]


def scan_mail(raw):
    if len(raw) > LIMIT:
        raise ValueError("Message supérieur à 5 Mio.")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if not msg.keys():
        raise ValueError("Format de message non reconnu.")
    findings = set()
    links = {}
    texts = [str(msg.get("subject", ""))]
    partial = bool(msg.defects)

    def domain(field):
        address = parseaddr(str(msg.get(field, "")))[1].casefold()
        return address.split("@")[-1] if "@" in address else ""

    if domain("reply-to") and domain("from") and domain("reply-to") != domain("from"):
        findings.add("Domaine de réponse différent de l’expéditeur affiché.")
    attachments = 0
    for i, part in enumerate(msg.walk()):
        if i >= 100:
            partial = True
            break
        fn = part.get_filename()
        if fn or part.get_content_disposition() == "attachment":
            attachments += 1
            if re.search(
                r"\.(exe|com|bat|cmd|scr|vbs|js|ps1|lnk|msi|iso|docm|xlsm)$",
                fn or "",
                re.IGNORECASE,
            ):
                findings.add("Pièce jointe potentiellement exécutable ou avec macros.")
            continue
        if part.get_content_type() not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except (ValueError, LookupError, UnicodeError):
            partial = True
            continue
        partial |= len(content) > 120000
        content = content[:120000]
        if part.get_content_type() == "text/html":
            html = Body()
            html.feed(content)
            html.close()
            texts.append(" ".join(html.text))
            for url, caption in html.links:
                if len(links) < 51:
                    links[url] = caption.strip()
        else:
            texts.append(content)
            for match in LINK.finditer(content):
                links[match.group().rstrip(".,;)")] = ""
                if len(links) > 50:
                    break
    text = " ".join(texts)
    if re.search(
        "urgent|immédiatement|suspendu|dernier rappel|immediately|suspended", text, re.IGNORECASE
    ):
        findings.add("Pression ou urgence dans le texte.")
    if re.search(
        "mot de passe|password|carte bancaire|code de vérification|virement|bank account",
        text,
        re.IGNORECASE,
    ):
        findings.add("Mention de données sensibles ou d’un paiement.")
    partial |= len(links) > 50
    for url, caption in list(links.items())[:50]:
        try:
            host, flags = analyse(url)
            if LINK.match(caption) and analyse(caption)[0] != host:
                findings.add("Un lien affiche un domaine différent de sa destination.")
            findings.update(host[:90] + " • " + flag for flag in flags)
        except ValueError:
            findings.add("Adresse non vérifiable.")
    title = "Message à vérifier" if findings else "Aucun indice détecté"
    if partial:
        title += " • Analyse partielle"
    return (
        title
        + f"\n{min(50, len(links))} lien(s) examiné(s) • {attachments} pièce(s) jointe(s) repérée(s)\n\n"
        + "\n".join("• " + flag for flag in sorted(findings)[:20])
        + "\n\nL’identité de l’expéditeur n’est pas authentifiée. Seuls les noms des pièces jointes sont examinés."
    )
