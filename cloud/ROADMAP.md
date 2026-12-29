# Roadmap: SIEM integration and robustness tests

Next stages of the cloud test environment. The goal stays defensive: measure
where the leak detector is strong and where it is blind, and show that a
rule-based SIEM (Wazuh) and the ML model cover **different** gaps, so together
they detect more than either alone.

Everything runs locally in Docker against our own Nextcloud test lab, with our
own test users and files. Each test is a scripted, labelled scenario scored the
same way as the 24-hour `day1` run; the deliverable is a table of what was
caught and what was missed.

Target machine: laptop with 32 GB RAM — enough for Nextcloud (~2 GB) and the
Wazuh stack (~6–8 GB) together.

---

## Stage 3 — Wazuh (the SIEM)

Wazuh is a free, open-source SIEM. It complements the model: the model judges
each event on its own ("is this one action a leak?"), while Wazuh reasons across
events ("is this account doing too much, too fast, or in a suspicious order?").

**Steps**

1. Add the Wazuh single-node stack (manager, indexer, dashboard) to
   `cloud/docker-compose.wazuh.yml`, kept separate so it can be started only
   when needed.
2. Point Wazuh at two log sources that already exist:
   - `cloud/logs/audit.log` — Nextcloud's own audit log;
   - `cloud/logs/dlp_alerts.jsonl` — the model's alert feed (the connector
     already writes this).
3. Write a small ruleset (`cloud/wazuh/rules/`) for patterns the model cannot
   see on its own:
   - repeated failed logins on one account;
   - a burst of reads or downloads of confidential files in a short window;
   - a privilege change (a user added to the admin group);
   - audit logging disabled, or the log file tampered with (file-integrity
     monitoring).
4. Confirm the model's alerts appear in the Wazuh dashboard next to Wazuh's own
   rule alerts, each with its risk score and the IF-THEN rule.

**Outcome for the report:** one dashboard showing both detection styles, and a
short comparison of what each approach is good at.

---

## Stage 4 — Robustness tests (`cloud/attacks.py`)

Each scenario is a labelled test case: it exercises one way the detector could
be evaded, so a *miss* is a documented limitation rather than a surprise. Scored
by the model and, once Stage 3 is in, checked against Wazuh too.

The model decides mainly from the `confidential` tag plus a share action, so the
tests are grouped by which link in that chain they probe.

**Family A — tag / content separation** (does the data still look confidential?)

| Test | What it measures |
|---|---|
| Content copied into a new, untagged file, then shared | Whether the model follows data or only the tag |
| Confidential files collected into an archive, then shared | Same, via a container file |
| Tag removed before sharing | Whether tag tampering is noticed at all |
| File renamed or moved before sharing | Whether tags stay attached by file ID (expected: yes) |

**Family B — channel disguise** (does the external exit look internal?)

| Test | What it measures |
|---|---|
| Confidential file placed in a folder; the folder is shared by link | Whether the connector inspects folder contents |
| Internal share first, later upgraded to a public link | Whether the later step is scored |
| Bulk sync-style download via an app password (reads, no share) | Whether read-only exfiltration is detected |

**Family C — timing and volume** (does spreading it out stay quiet?)

| Test | What it measures |
|---|---|
| One confidential file leaked per day over a week | The model scores each in isolation; this is where a Wazuh volume rule helps |
| Many confidential reads in two minutes | A volume pattern the model misses but Wazuh catches |

**Deliverable:** a results table — test → caught by model? → caught by Wazuh? →
caught by either — produced by an evaluation script like `cloud/evaluate.py`.
The misses feed directly into the report's "limitations and future work".

---

## Stage 5 — Report

- Add a short "defence in depth" section: model vs rules vs the two combined.
- Fold the robustness table into the evasion discussion already drafted.

---

## Rough effort

| Stage | Effort | Main cost |
|---|---|---|
| 3 — Wazuh | half a day | certificates and the dashboard setup |
| 4 — robustness tests | a few hours | writing and labelling each scenario |
| 5 — report | short | once 3 and 4 produce their tables |
