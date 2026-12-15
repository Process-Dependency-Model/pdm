# Security Policy

## Supported Versions

Security fixes will be prioritised for the latest published version of PDM.

Older versions may not receive security updates. Users are encouraged to upgrade to the latest available release.

## Reporting a Vulnerability

The PDM project takes security vulnerabilities seriously.

If you discover a potential security vulnerability in PDM, please report it responsibly through GitHub's **Private Vulnerability Reporting** feature.

Navigate to the repository's **Security and quality → Advisories → Report a vulnerability** section to submit a private report.

Please do not disclose security vulnerabilities through public GitHub Issues, Pull Requests, or Discussions.

## Information to Include

When reporting a vulnerability, please provide as much of the following information as possible:

- Description of the vulnerability.
- Affected PDM version and supported Linux distribution.
- Steps to reproduce the issue.
- Potential security impact.
- Proof of concept or relevant logs, where applicable.
- Any suggested mitigation, if known.

## What to Expect

The maintainer will review submitted reports and may request additional information to understand and validate the issue.

Where a vulnerability is confirmed, appropriate remediation and a security update will be considered based on its severity and impact.

The project aims to follow responsible disclosure practices and coordinate with the reporter before publicly disclosing a confirmed vulnerability.

## Scope

Security reports may include issues involving:

- eBPF programs and kernel interaction.
- Privilege requirements and process access.
- Dashboard authentication and HTTPS implementation.
- Local web server and network exposure.
- Data handling, storage, and information disclosure.
- Third-party components included with PDM.
- Build, packaging, and installation mechanisms.

Thank you for helping improve the security of PDM.