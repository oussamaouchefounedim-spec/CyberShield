# CyberShield security policy

## Current release decision

**CVE-2026-92786 - LightGBM remains open. Publication authorization is NO-GO.** Keep the vulnerability visible in dependency audit results, SBOMs and release reports until an official remediation is available and validated. A passing technical CI run does not override the release gate.

CyberShield has no claimed antivirus or EDR certification and is not a guaranteed replacement for Microsoft Defender or commercial protection. Keep system protections enabled.

## Reporting a vulnerability

Use the [private GitHub vulnerability reporting form](https://github.com/oussamaouchefounedim-spec/CyberShield/security/advisories/new). Include the component, version, operating system and observed behavior. Remove keys, email addresses, personal paths and confidential documents. Do not attach malware or personal data.

The project is temporarily paused, so response time is not guaranteed. Avoid public issue reports for details that could expose an exploitable weakness.

## Distribution and historical releases

No stable CyberShield 4.0 package or installer is currently offered. Older GitHub releases and assets are retained as historical records, but they are not recommended for current use. No browser is qualified for a stable extension distribution.

A SHA-256 digest checks bytes against a reference; it does not prove publisher identity or software safety. A signature must be verified separately. Do not treat an old checksum as qualification for a current build.

## Site maintenance

After reviewing website source or styles, build and validate the generated site:

```powershell
python -B docs/build_site.py
python -B site_integrity.py
```

The integrity checker verifies generated pages, local links and anchors, locale metadata, content security policy, static assets, pause messaging, the absence of old asset links and the visible LightGBM NO-GO state. It does not check remote URL availability, recalculate archived artifacts, or verify digital signatures.

GitHub Pages is configured separately. Publishing the source repository and pause-status documentation may proceed under explicit project authorization even while binary distribution remains NO-GO. A site deployment is not product release authorization.

The site does not use analytics. Its HTML includes a restrictive content security policy. The protection against framing is implemented in JavaScript; an HTTP `frame-ancestors 'none'` header requires hosting that permits custom headers.
