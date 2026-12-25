# Contributing to CyberShield

CyberShield development is temporarily paused. Contributions may not receive review or a response, and an accepted code change does not authorize a release.

Before opening a change:

- Read [PROJECT_STATUS.md](PROJECT_STATUS.md) and [PROJECT_STRUCTURE.md](PROJECT_STRUCTURE.md).
- Keep historical generations separate unless a reviewed change explicitly targets them.
- Do not add private QA material, audit evidence, local backups, credentials, or model files without approved provenance and licensing.
- Do not attach suspicious files, personal data or secrets to issues or pull requests. Follow [SECURITY.md](SECURITY.md) for security reports.
- Keep release-gate results, SBOMs and vulnerability findings visible. Never convert an open risk into a passing status by suppressing a check.

For Python changes, the configured CI uses Windows and Ubuntu with Python 3.12 and 3.13. Local test instructions are in [README.md](README.md). A passing test run is not release authorization.
