# Repository structure

This index describes the public repository at the pause preparation date. It does not declare every directory part of a supported product or recommend merging historical trees.

| Path | Role | Status |
| --- | --- | --- |
| `app.py`, `engine.py`, `security_core.py`, related root modules | Current desktop source and shared scan/security contracts | Experimental source; not a stable distribution |
| `windows/` | Windows build and packaging support | Not a published installer |
| `linux/` | Ubuntu/Linux packaging and integration scripts | Not a published package |
| `extension/` | Chromium browser extension source | Historical/experimental; no browser qualified for stable distribution |
| `docs/` | Static multilingual site and its source content, assets and generator | Public documentation; no package links while paused |
| `tests/` and root `test_*.py` | Current and historical automated checks | Run only in the documented environments |
| `.github/workflows/` | CI, security, SBOM and manual publication controls | Evidence workflows; publication remains NO-GO |
| `models/` | Model and tokenizer resources with separate provenance/licensing considerations | Inspect notices and provenance before redistribution |
| `training/`, root training scripts and `tools/` | Model/training utilities, audit and isolation tooling | Development and research support |
| `advanced2/` | Earlier CyberShield generation | Historical; keep separate from the root application |
| `suite3/` | CyberShield 3 preview generation | Historical/experimental; not a stable product |
| `CYBERSHIELD_4_PHASE25/` | Earlier phase 2.5 implementation | Historical development tree |
| `baseline/` | Baseline and model evaluation material | Research/baseline material |

`qa/`, private audit evidence, workstation backups and ignored local model files are not part of this public structure and must not be added to public commits. No directory was moved or deleted as part of this pause preparation.

For platform and release status, see [PROJECT_STATUS.md](PROJECT_STATUS.md). For third-party and model licensing, follow the notices present beside each component.
