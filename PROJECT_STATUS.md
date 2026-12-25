# CyberShield project status

**Status date: 2026-12-25**

## Current state

CyberShield is an individual open-source project whose development is temporarily paused. The source remains available in this repository. No stable CyberShield 4.0 package or installer is authorized or offered for download.

The public baseline inspected for this status was `main` at `a58512e895bf311256675a556f6ede769738544a`. The candidate snapshot was `release/cybershield-4.0-prepublication` at `3503c01861be9ed54b44aa1c8842ec6996e90d33`, and the pause work is recorded by commit `e089aa8c40f658a038749e69920356b964c0d015`. These references document the inputs to the final consolidation; they do not represent a stable release or distribution authorization.

## Platform scope

| Platform | Product scope | Distribution status |
| --- | --- | --- |
| Windows 10/11 | Targeted and covered by configured CI | No stable installer |
| Ubuntu | Targeted and covered by configured CI | No stable package |
| macOS | Unsupported | No qualification or distribution |
| Android | Unsupported | No supported client or distribution |
| Browser extension | No browser currently qualified for stable distribution | Historical archives are not recommended |

CI coverage is evidence about the tested source on the named runners. It is not a published package qualification or a security certification.

## Security and release decision

**CVE-2026-92786 in LightGBM remains open. Publication authorization is NO-GO.** The dependency audit, SBOMs and audit reports must continue to preserve the vulnerability until an official fix is available and validated. A technical CI pass must not override this release gate.

CyberShield does not claim antivirus or EDR certification and is not presented as a guaranteed replacement for Microsoft Defender or commercial protection. Keep system protections enabled.

## Historical releases

GitHub contains the historical tags `v0.4.0`, `v0.4.0-linux`, `v3.0.0-preview.1`, `extension-v2.1.0`, `extension-v2.1.1`, `extension-v2.2.0` and `extension-v2.2.1`. Their releases and assets have been preserved. They are not recommended as current downloads. The 3.0 release is a prerelease; the 0.4 Windows release is described as experimental; the extension releases do not establish current browser qualification.

No tag `v4.0.0` exists. Do not infer a stable version from the newest tag or from a branch name.

## Repository and branch handling

`main` is the public reference branch. `release/cybershield-4.0-prepublication` remains a separate candidate branch. Historical and review branches are preserved because their unique commits have not been independently reviewed for integration. The local `qa/` directory, private audit reports, backups and local model files are excluded from public commits.

The branch inventory and private material checks are recorded in the private preparation report, outside this repository.

## Criteria to resume work

1. Review the current `main`, candidate and historical branch differences before choosing a development base.
2. Obtain and validate an official remediation for CVE-2026-92786; rerun `pip-audit`, regenerate SBOMs and preserve audit evidence.
3. Run Windows and Ubuntu CI on supported Python versions, including Ruff, mypy, security, quarantine and isolation checks. Record any unavailable runner as blocked, never as passed.
4. Review dependency provenance, model licensing and integrity, signing, packaging and release contents.
5. Qualify browser support separately if an extension distribution is intended.
6. Obtain a passing, explicit release authorization before creating any stable release or package.
7. Update this status, the changelog, site and translations together, then request review before deployment.

Until these conditions are met, the project remains paused and publication remains NO-GO.
