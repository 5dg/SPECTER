# Security Policy

## Safety model

SPECTER is a static-only artifact-triage service. It must not execute submitted bytes, import an uploaded file as code, launch a shell, contact extracted indicators, perform external enrichment by default, or retain submitted sample bytes.

## Reporting a vulnerability

Use GitHub's private security-advisory reporting flow or the contact method on the repository owner's profile. Do not include production malware samples, credentials, personal data, or sensitive customer intelligence in a public issue.

Include the affected version, reproduction steps using a harmless fixture, expected behavior, observed behavior, and impact.

## Handling samples

Only submit artifacts you are authorized to analyze. Treat all submitted bytes and extracted metadata as potentially sensitive. Production deployments must add authentication, retention controls, isolation, quotas, and an organizational sample-handling policy.
