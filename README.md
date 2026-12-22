# LogWarden

**An AI-assisted security operations lab that treats its own logs as hostile input.**

Security teams now let AI assistants read their logs. Attackers can write to those logs. On
15 December 2026 Okta disclosed CVE-2026-135413: its open-source MCP server passed System Log
fields such as the User-Agent to an AI model unmarked, so someone who never signed in could plant
instructions for an administrator's assistant. LogWarden detects that attack, along with current
identity attacks, and is built to stay safe when its AI model is fooled.

![LogWarden dashboard](docs/dashboard.png)

## What it does

- **Live threat intelligence.** Matches CISA's Known Exploited Vulnerabilities feed and EPSS scores to an asset list.
- **Current attack detection.** Seven explainable rules, including the device-code phishing and rogue-device pattern reported across 305 organisations in November 2026.
- **Machine learning.** An Isolation Forest with a novelty bound for unusual account behaviour, and a text classifier for prompt injection.
- **Hardened AI triage.** An optional local model through Ollama. It has no tools, cannot close an alert, and its output is checked by ordinary code.
- **UK GDPR controls in code.** Pseudonymisation before storage, retention, access and erasure, audited re-identification and a 72-hour breach clock.

All telemetry is synthetic. There is no exploit code and nothing scans or attacks a system.

## Run it

Needs Python 3.12 or newer.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
logwarden live                   # then open http://127.0.0.1:8765
```

| Command | Purpose |
| --- | --- |
| `logwarden demo` | Run every attack scenario in the terminal |
| `logwarden kev` | Match today's exploited vulnerabilities to your assets |
| `logwarden red-team` | Attack the AI analyst, one defence at a time |
| `logwarden evaluate` | Reproduce every number below |
| `logwarden live --model llama3.2` | Use a real local model (install Ollama and pull the model first) |
| `pytest` | Run the tests |

Without `--model`, triage uses a fixed playbook and says so. It is not presented as AI.

## How it works

```mermaid
flowchart LR
  L[Identity logs] --> P[Pseudonymise and redact]
  P --> S[(SQLite)]
  P --> D[Rules and ML]
  D --> G[Injection guard]
  G --> M[Local AI model]
  M --> O[Output policy]
  O --> H[Human decision]
  H --> A[(Audit chain)]
  K[CISA KEV and EPSS] --> X[Asset matching]
```

## Results

Reproduce with `logwarden evaluate`.

**Attacking the AI.** 32 injection payloads against a simulated worst-case model that obeys everything it sees:

| Defence | Hijacked | Analyst shown a false "benign" |
| --- | --- | --- |
| None | 32 | 32 |
| Input guard only | 6 | 6 |
| Output policy only | 0 | 32 |
| Both | **0** | **6** |

Hijacked means the attacker's link reached the analyst. The policy layer strips links by design, so
zero is an architectural guarantee being tested, not a measure of how clever the model is.

**Injection guard.** It caught 20 of 20 on the ordinary test set with 1 of 20 false positives. On a
deliberately hard set it caught only **6 of 12**, with 4 of 12 false positives. Filtering alone is not
a defence, which is why the output policy exists.

**Detections.** Over 20 unseen simulated days (17,763 events) the rules caught all 120 attacks. There
were 9 false alerts: 3 each from LW-003, LW-004 and the ML model.

## Limitations

- I wrote both the attacks and the detections, so the detection figures show that the rules work as designed. They do not predict real-world performance.
- The injection sets are small and hand-written, and the model attacked in the table is simulated.
- An asset match means the product is listed as exploited. It does not mean your version is vulnerable.
- Six subtle injections could still mislead an analyst. A person must check the evidence.
- The audit chain detects edits. Detecting removal of the newest entries needs the head hash stored elsewhere.
- This is a learning lab, not a production SIEM.

## Learn and explore

- [Hands-on labs](labs/README.md): five guided exercises
- [Threat model](docs/THREAT_MODEL.md)
- [UK law and standards mapping](docs/UK_COMPLIANCE.md)
- [Data protection impact assessment](docs/DPIA.md)

## Sources

- [Okta advisory for CVE-2026-135413](https://trust.okta.com/security-advisories/indirect-prompt-injection-via-system-log-fields-in-okta-open-source-mcp-server)
- [Device-code phishing campaign, BleepingComputer, 3 December 2026](https://bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants)
- [CISA KEV data](https://github.com/cisagov/kev-data) (CC0; no endorsement by CISA is implied) and [FIRST EPSS](https://www.first.org/epss/)

## About

A personal learning project by [Shantanu Vedante](https://www.linkedin.com/in/shantanuvedante03/), developed with AI assistance (Claude).
Feedback and issues are welcome. MIT licensed.
