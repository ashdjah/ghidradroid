# Security policy (WIP)

GhidraDroid is a work-in-progress, offline reverse engineering workbench.
No stable release exists yet, and no security updates are promised.

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub: open the
repository's **Security** tab and choose **Report a vulnerability**
(GitHub private vulnerability reporting). Do not open a public issue before a
fix is available.

Please include:

- the affected version or commit;
- steps to reproduce, with a small proof-of-concept file if needed;
- the expected impact.

## Scope

In scope:

- the web workbench (`src/`);
- the Android shell (`android/`);
- the parsers for APK, DEX, AXML, ARSC and ELF input.

Out of scope:

- attacks that need a rooted device or a compromised operating system;
- memory or CPU exhaustion from very large or crafted input: there is no file size cap in this WIP build, so such denial of service is a known limitation; memory-safety bugs in the parsers remain in scope;
- issues in third-party dependencies with no exploit path in this project.

## Notes

- The Android app requests only the `INTERNET` permission, used for the launch-time GitHub update check (one anonymous HTTPS request to `api.github.com`; no file or device data is sent). File analysis stays on-device; there is no in-app download or install.
- Pre-release APKs are test-signed (stable test update key in CI secrets, or the public debug key when it is not configured). They are not production-signed and are for testing only.
- See [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) for the current review, fixes and residual risks.
