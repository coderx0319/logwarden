# Data protection impact assessment: worked example

A training example for a fictional UK employer. A real DPIA needs the organisation's own facts and
sign-off.

**Purpose:** detect account takeover and data theft in staff sign-in logs.
**Data:** account, address, country, device text, time and action. No message content.
**People:** employees and contractors.
**Proposed lawful basis:** legitimate interests, subject to a written assessment.
**Necessity:** content monitoring and keystroke logging were rejected as disproportionate.

| Risk to people | Before | Measure | After |
| --- | --- | --- | --- |
| Monitoring feels intrusive or is reused for performance management | High | Security-only purpose, staff notice, no productivity reports | Medium |
| A false alert leads to unfair treatment | High | Human decision with a reason; ML labelled as a signal, not proof | Medium |
| Analysts browse identities | Medium | Pseudonyms by default; re-identification is audited | Low |
| Logs are sent to an outside AI provider | High | Only a model on the same machine is accepted | Low |
| Logs are kept too long | Medium | Retention command and default period | Low |
| Unusual hours or travel reveal private circumstances | Medium | Contact the person first; minimise detail in reports | Medium |

**Before going live:** consult staff, publish a privacy notice, test fairness for shift and part-time
workers, schedule the purge, and obtain data protection officer advice.
