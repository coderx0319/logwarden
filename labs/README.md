# Hands-on labs

Use only the synthetic data here. Accessing systems without permission is an offence under the
Computer Misuse Act 1990. Keep your notes and screenshots in `labs/my-notes/`: they are the evidence
that you did the work.

## Lab 1: Investigate a rogue device (30 minutes)
1. Run `logwarden live` and open the "Device-code sign-in followed by new device" alert.
2. Write a timeline from the evidence. Why is a password reset not enough?
3. Decide, give a reason, and stop the server. Run `logwarden audit-verify`.

**Stretch:** write the Conditional Access change you would recommend, and who it could disrupt.

## Lab 2: Attack the AI analyst (45 minutes)
1. Run `logwarden red-team` and explain each row in your own words.
2. Add three injections of your own to the `challenge` list in `injection_corpus.json`. Predict the result, then run it again.
3. Explain why tuning the guard on the challenge set would make the score meaningless.

**Stretch:** connect Ollama with `--model` and compare a real model with the simulated one.

## Lab 3: Patch what is being exploited today (30 minutes)
1. Run `logwarden kev`.
2. Write your own inventory file and use `--inventory`.
3. Pick the top match. Read the vendor advisory and find the fixed version.

**Stretch:** argue for or against the priority weights in `feeds.py`.

## Lab 4: Handle a personal data breach (45 minutes)
1. Run `logwarden demo` and treat the mass download as a real incident.
2. Start a record: `logwarden breach --aware-at 2026-12-22T09:00+00:00 --risk likely`, using your own time.
3. Complete every heading. Would you notify the ICO? Would you tell the people affected?
4. Practise the rights requests: `logwarden rights access user01@example.com`, then `erasure`. Explain any events that were held.

## Lab 5: Write a detection (60 minutes)
1. Choose a gap, such as repeated device registrations by one account.
2. Write a failing test first, then add the rule to `detect.py` with a MITRE technique.
3. Run `logwarden evaluate`. Did false alerts go up?

**Stretch:** cut the three LW-004 false alerts without missing any attacks.
