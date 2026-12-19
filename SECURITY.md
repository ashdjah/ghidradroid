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
- denial of service from files larger than the documented 64 MB limit;
- issues in third-party dependencies with no exploit path in this project.

## Notes

- The Android app requests no Android permissions and does not declare `INTERNET`.
- Debug APKs are signed with a public debug key and are for testing only.
- See [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) for the current review, fixes and residual risks.
