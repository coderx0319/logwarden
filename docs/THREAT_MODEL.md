# Threat model

Assets: pseudonymised logs, the pseudonymisation key, alert decisions, the audit trail.
Trust boundaries: log input, threat feeds, the AI model, the browser.

| Threat | Control | Remaining risk |
| --- | --- | --- |
| Instructions planted in logs | Guard, quarantine, untrusted-data markers, output policy, no tools | Subtle text can still mislead a person |
| Model invents evidence or actions | Evidence must exist; actions come from an allow-list | A wrong but valid summary |
| Data leaks through an AI link | Links stripped; model endpoint limited to this machine | None known through this route |
| Malicious log text runs in the browser | `textContent` only, strict Content Security Policy | Browser flaws |
| Another website controls the dashboard | Loopback binding, Host check, per-run token | Other programs on the same computer |
| Hostile or altered feed | HTTPS only including redirects, size limit, schema check | A compromised publisher |
| Database stolen | Pseudonyms, key kept separately with owner-only access | Database is not encrypted: use full-disk encryption |
| Audit trail edited | Hash chain | Newest entries removed, unless the head hash is stored elsewhere |
| Vulnerable dependency | `pip-audit` in CI, few dependencies, pinned actions | Zero-day flaws |

On Windows the key file relies on folder permissions, because POSIX modes do not apply.

Mapping: OWASP LLM01 (prompt injection), LLM05 (improper output handling), LLM06 (excessive agency);
MITRE ATLAS AML.T0051.001 (indirect prompt injection).
