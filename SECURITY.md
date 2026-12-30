# Security Policy

## Supported Versions

This project is currently maintained on its default branch, `main`.
Security fixes are applied to the latest version where practical. No
release-version support guarantees are currently published.

## Reporting a Vulnerability

Please do not disclose suspected vulnerabilities in public issues.

Use GitHub's private vulnerability reporting feature for this repository
when available. If private reporting is unavailable, contact the repository
maintainer privately through a verified contact channel listed on the
maintainer's GitHub profile.

Include the affected commit or version, impact, reproduction details, and
any suggested mitigation. Please allow the maintainer reasonable time to
investigate and coordinate a fix before public disclosure.

## Scope and Safe Use

The tool is intended for authorized, passive/public-source reconnaissance.
Do not use it to access systems or data without permission. Never include
real credentials, API keys, personal data, or client-specific reconnaissance
outputs in public bug reports.

## Sensitive generated reports and repository history

Reconnaissance reports can contain target-specific intelligence and personal data. Keep generated reports out of version control and store them only in approved, access-controlled locations. The repository ignores common generated report paths, but adding an ignore rule or deleting a tracked report does not erase earlier Git history. If a sensitive report, credential, or personal-data artifact was committed, treat it as exposed: revoke or rotate affected credentials, notify the appropriate data owner, and coordinate a repository-history rewrite with all collaborators before force-pushing rewritten history. Do not publish the affected report while cleanup is pending.
