# UK law and standards mapping

Checked 22 December 2026. This is an engineering mapping, not legal advice or certification. The lab
uses synthetic data; the controls show how a real deployment could *support* compliance.

## UK GDPR and Data Protection Act 2018

| Requirement | In the code | Still needed in an organisation |
| --- | --- | --- |
| Data minimisation, Art 5(1)(c) | `privacy.py` redacts free text; strict event fields | Review which logs are needed |
| Storage limitation, Art 5(1)(e) | `purge` | A justified period; 90 days is only a default |
| Accountability, Art 5(2) | Audit chain, reasons required | Policies, training, a records-of-processing entry (Art 30) |
| Lawful basis, Art 6 | Not something code can decide | Legitimate interests assessment |
| Access, Art 15 | `rights access` | Identity checks and review of other people's data |
| Erasure, Art 17 | `rights erasure`; open evidence is held and reported | A decision on whether an exemption applies |
| Design and security, Arts 25 and 32 | Pseudonymise before storage; separate key | Disk encryption, access control, backups |
| Breach reporting, Arts 33 and 34 | `breach` shows the 72-hour point | A person assesses risk and reports |
| Impact assessment, Art 35 | [DPIA example](DPIA.md) | Data protection officer review |

Pseudonymised data is still personal data.

## Data (Use and Access) Act 2025

The ICO says all its data protection provisions were in force by 19 June 2026.

- **Automated decisions (UK GDPR Arts 22A to 22D).** LogWarden never makes a decision about a person. The AI recommends and a named human decides.
- **Complaints.** Organisations now need a way to handle data protection complaints. This lab does not provide one.
- **Recognised legitimate interests.** Do not assume security monitoring qualifies. Assess ordinary legitimate interests first.

## Cyber law and standards

- **Computer Misuse Act 1990.** Simulation only: no scanning, exploitation or credential testing.
- **NIS Regulations 2018.** Relevant to operators of essential services and some digital providers. They do not apply to a personal lab.
- **Cyber Security and Resilience Bill.** Reported as agreed by both Houses on 14 December 2026 and awaiting Royal Assent on 17 December. Check its status before quoting it.
- **Cyber Essentials v3.3 (April 2026).** Requires high-risk and critical updates within 14 days of release. `kev` uses the earlier of CISA's date and 14 days after listing. That is a planning aid: the scheme counts from the *vendor's release date*, and CISA's dates bind US federal agencies, not UK organisations.

## Sources

- [ICO: Data (Use and Access) Act guidance](https://ico.org.uk/about-the-ico/what-we-do/legislation-we-cover/data-use-and-access-act-2025/the-data-use-and-access-act-2025-what-does-it-mean-for-organisations)
- [ICO: personal data breaches](https://ico.org.uk/for-organisations/report-a-breach/personal-data-breach/personal-data-breaches-a-guide/)
- [NCSC: Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/sites/default/files/2026-11/Cyber-Essentials-Requirements-for-IT-Infrastructure-v3-3.pdf)
- [Cyber Security and Resilience Bill status](https://www.cm-alliance.com/cybersecurity-blog/uk-cyber-security-and-resilience-bill-what-it-means-and-how-to-prepare)
