"""Generate a private preview or verify a separately authorised deployment."""

import argparse
import datetime
import html
import json
import re
import urllib.request
from pathlib import Path
from tempfile import TemporaryDirectory

from release import MSI, OWNER, ROOT, auth, compare, require, sha

SITE = "https://oussamaouchefounedim-spec.github.io/CyberShield/windows/"
REPO = "https://github.com/" + OWNER


def render(data=None):
    v = "0.5.1 · proposée"
    publisher = date = size = digest = "En attente"
    button = "<button disabled>Téléchargement indisponible</button>"
    status = "APERÇU PRIVÉ · PUBLICATION BLOQUÉE"
    if data:
        v = data["version"]
        require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", v), "Invalid version")
        date = datetime.date.fromisoformat(data["date"]).isoformat()
        publisher = html.escape(data["publisher"])
        size = f"{data['size']:,} octets".replace(",", " ")
        digest = data["sha256"]
        require(re.fullmatch("[a-f0-9]{64}", digest), "Invalid digest")
        button = f'<a class="cta" href="{REPO}/releases/download/v{v}/{MSI}">Télécharger le MSI x64 ↓</a>'
        status = "SIGNATURE AUTHENTICODE VÉRIFIÉE"
    return f"""<!doctype html><html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer"><title>CyberShield pour Windows | Téléchargement et vérification</title>
<style>
*{{box-sizing:border-box}}body{{margin:auto;max-width:1060px;padding:0 5% 50px;font:17px/1.6 system-ui;color:#d4dfef;background:radial-gradient(ellipse at 86% 0%,#123c50,transparent 55%),#081224}}
header,section{{display:flex;justify-content:space-between;align-items:center;gap:24px;flex-wrap:wrap}}header{{padding:22px 0;border-bottom:1px solid #335064}}strong{{font-size:22px;color:white}}a,small,svg{{color:#68efd4}}small{{font-weight:700;letter-spacing:1px}}section{{padding:60px 0 36px}}article{{flex:1 1 320px;min-width:0}}h1{{font-size:clamp(36px,5vw,62px);line-height:1.07;letter-spacing:-.05em;color:white;margin:.4em 0}}h2{{font-size:21px;color:white}}aside{{flex:1 1 290px;min-width:0;background:#11243a;border:1px solid #365571;border-radius:20px;padding:24px;overflow-wrap:anywhere}}dt{{color:#a7bfd6;font-size:14px}}dd{{margin:0 0 11px}}button,.cta{{display:inline-block;background:#69f2d5;color:#092739;padding:15px 20px;font:bold 16px system-ui;border:none;border-radius:9px;text-decoration:none}}button:disabled{{background:#344a61;color:#deebfc}}footer{{border-top:1px solid #335064;padding-top:20px;font-size:15px}}
</style>
<header><strong><svg width="23" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M12 2L22 6Q22 18 12 22Q2 18 2 6Z M7 11L11 15L17 8"/></svg> CyberShield</strong><a href="#verification">Vérifier le fichier</a></header>
<main><section><article><small>{status}</small><h1>CyberShield<br>pour Windows</h1>
<p>Analysez vos fichiers localement, consultez les alertes et gérez la quarantaine. Les détections sont expérimentales. Gardez Microsoft Defender actif.</p>{button}
<p>Version {v} · Cible Windows 11 x64</p></article>
<aside><h2>Fiche de distribution</h2><dl><dt>Éditeur du certificat</dt><dd>{publisher}</dd><dt>Publication</dt><dd>{date}</dd><dt>{MSI}</dt><dd>{size}</dd><dt>Empreinte SHA-256</dt><dd><code>{digest}</code></dd></dl></aside></section>
<h2 id="verification">Vérifier et installer</h2><ol><li>Comparez le résultat de Get-FileHash sur le MSI avec l’empreinte ci-dessus.</li><li>Dans Propriétés → Signatures numériques, contrôlez l’éditeur, la validité et l’horodatage. En cas d’écart ou d’alerte, arrêtez l’installation.</li><li>Une fois les contrôles réussis, lancez le MSI et suivez l’assistant. Pour le retirer, ouvrez Applications installées dans Windows.</li></ol>
<h2>Notes de version</h2><p>Analyse locale EMBER des exécutables PE32 et PE64. Contrôle de la configuration et des journaux. Une signature identifie l’éditeur sans garantir l’absence de menace.</p></main>
<footer><b>Confidentialité</b><p>Cette page ne dépose aucun cookie applicatif. GitHub héberge le site et les téléchargements et reçoit les requêtes. Les fichiers analysés restent sur le poste. Vérifiez les données avant tout envoi facultatif à un assistant distant.</p><a href="{REPO}/issues">Assistance publique</a> · Ne joignez aucun fichier personnel ni secret.</footer></html>"""


def fetch(url, path):
    class HTTPS(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            require(newurl.startswith("https://"), "Unsafe redirect")
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    with (
        urllib.request.build_opener(HTTPS()).open(url, timeout=60) as response,
        path.open("xb") as f,
    ):
        require(response.status == 200, "HTTP error")
        while chunk := response.read(1048576):
            f.write(chunk)


def validate(folder, policy):
    require(policy["approvedVM"] == sha(folder / "vm.json"), "VM proof not approved")
    data = json.loads((folder / "evidence.json").read_text(encoding="utf8"))
    vm = json.loads((folder / "vm.json").read_text(encoding="utf-8-sig"))
    path = folder / MSI
    digest = sha(path)
    require(
        policy["approvedCommit"] == data["commit"]
        and policy["approvedMSI"] == digest == data["sha256"]
        and data["size"] == path.stat().st_size,
        "Unapproved MSI",
    )
    require(
        policy["subject"] == data["publisher"] and policy["version"] == data["version"],
        "Wrong release",
    )
    require(
        vm["sha256"].lower() == digest
        and all(
            vm.get(k) is True
            for k in (
                "install",
                "upgrade",
                "launch",
                "models",
                "logs",
                "quarantine",
                "uninstall",
            )
        ),
        "VM tests missing",
    )
    compare([data["installer"]], {MSI: digest})
    data["date"] = policy["date"]
    return data


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("mode", choices=["preview", "prepare", "check-live"])
    for key in ("folder", "policy", "tool"):
        cli.add_argument("--" + key, type=Path)
    a = cli.parse_args()
    if a.mode == "preview":
        Path(__file__).with_name("preview.html").write_bytes(render().encode())
    else:
        folder = a.folder.resolve()
        policy = a.policy.resolve()
        require(not policy.is_relative_to(ROOT), "External approval required")
        data = validate(folder, json.loads(policy.read_text(encoding="utf-8-sig")))
        page = render(data).encode()
        with TemporaryDirectory() as tmp:
            path = folder / MSI
            if a.mode == "check-live":
                live = Path(tmp) / "page"
                fetch(SITE, live)
                require(live.read_bytes() == page, "Published page differs")
                path = Path(tmp) / MSI
                fetch(f"{REPO}/releases/download/v{data['version']}/{MSI}", path)
            proof = auth(
                "Verify", a.tool.resolve(), policy, path, Path(tmp) / "verify.json"
            )
            compare(proof, {MSI: data["sha256"]})
            if a.mode == "prepare":
                target = folder / "site/windows"
                target.mkdir(parents=True, exist_ok=False)
                (target / "index.html").write_bytes(page)
            print("Verified", a.mode, data["sha256"])
