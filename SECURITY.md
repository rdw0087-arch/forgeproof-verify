# Security Policy

## Reporting a vulnerability
Do NOT open a public issue for a security vulnerability.
- Preferred: GitHub Private Vulnerability Reporting — the "Report a vulnerability" button under the Security tab.
- Or email: support@musicforge-ai.com with subject "SECURITY:"
We aim to acknowledge within 3 business days and to provide a remediation timeline after triage.

## Scope that matters most
- Any way to make a tampered receipt verify, or a valid one fail.
- Canonicalization divergence between `reference/canonical.py` and `verify/verify.js` — a body that canonicalizes differently in the two implementations is a critical defect.
- Key handling in examples or fixtures: fixture keys are throwaway and their private halves are deleted at generation; a report that any real key material appears in this repo is treated as critical.

## Supported versions
Only the latest release on the default branch is supported.
