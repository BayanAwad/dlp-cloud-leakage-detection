# Cloud test environment

A private cloud (Nextcloud in Docker) used to test the model on real cloud audit logs: test users in the dataset's roles do normal work and planned leaks, a connector turns the audit log into the model's 11 attributes, and the results are compared with the true labels.

## Pieces

| File | Does |
|---|---|
| `docker-compose.yml` | Nextcloud 31 + MariaDB, Nextcloud at http://localhost:8080 |
| `setup.py` | audit log, 5 role groups, 10 test users, file tags, each user's login method |
| `nc.py` | acts as a test user (password, app password or browser + TOTP login) |
| `scenario.py` | labelled activity: normal work and four kinds of planned leak |
| `connector.py` | audit log → model events → risk score, label and rule; alerts to `logs/dlp_alerts.jsonl` |
| `evaluate.py` | joins true labels to scored events → `reports/cloud/<run>/` |

## Results: 24-hour live run `day1` (4–5 Nov 2026)

320 episodes (74 leaks) by 10 test users over a real day; 433 labelled file actions, all found in the audit log and scored live. Full tables in `reports/cloud/day1/`.

| Measure | Cloud run | Kaggle test set |
|---|---|---|
| Recall (per action) | **0.921** | 0.827 |
| Precision (per action) | **0.796** | 0.507 |
| Alert rate | 44% | 51% |
| Leak episodes caught | 72 / 74 (97%) | |
| Normal episodes with an alert | 39 / 246 (16%) | |
| Event lag, log line → scored (median / p95) | 2.6 s / 12 s | |
| Scoring time (median) | 3.4 ms | |

- **All 11 attributes recovered for 100% of actions;** the login method matched the true one for all 433 (password 113, app password 128, TOTP 192).
- **False alarms come from confidential files:** 83% of normal reads of a confidential file and 65% of normal internal shares of one raise an alert; other normal work almost never does (≤ 6%).
- **Evasion, on real logs:** a confidential file shared by public link was caught every time, at night and in office hours alike. An internal share to an accomplice was caught in 46% of cases during office hours (80% at night), and is indistinguishable from a normal internal share of a confidential file (65% alerted).
- **Caveat:** the leaks were written by us with the attributes the model relies on (confidential file + share), and normal users never share confidential files externally, so these numbers are optimistic about real insiders. What the run shows for real: the attributes can be rebuilt from cloud logs, scoring works live within seconds, and internal staging in office hours remains the weak spot.

## Network view (stage 4, steps 1–2 done)

The audit log says *who did what to which file*; it has no byte counts or destinations. The lab now also records the network side:

- **Two lab networks** in `docker-compose.yml`: `office` (10.10.0.0/24) and `internet` (203.0.113.0/24, a range reserved for tests). Test users work through the **office gateway** (port 8081); outside receivers who open public links come through **internet gateways** (8091 partner, 8092 and 8093 unknown receivers). Each gateway is a small nginx proxy with a fixed address, so every transfer has a real source and destination.
- **Web access log** `logs/access.log` (`apache/dlp-access.conf`): one JSON line per request with the peer address, bytes out and in, duration and Nextcloud's request id, which joins it to the audit log's user and file.
- **`flows.py`** turns it into transfer records (peer, zone office/internet, kind such as `link-download`, bytes out) and summarises data leaving the cloud by destination. `nc.public_download(url, via)` plays an outside receiver.

- **Zeek flow sensors** (`zeek-office`, `zeek-internet`, config in `zeek/dlp.zeek`) watch each lab network's bridge and write `logs/zeek/<network>/conn.log`: one JSON record per connection with both addresses and ports, duration, bytes and packets each way. **`zeekflows.py`** links each flow to its web request by client address and port, so a flow is tied to its request id, user and file.
- **Scenario** (new runs only): files now have realistic sizes (confidential 0.4–1.8 MB, ordinary 5–160 KB). Every public link is opened by someone outside: normal links mostly by the partner, leaked ones mostly by unknown receivers (sometimes the partner, so a new address alone is not the answer). The staged leak now goes on: the internal accomplice links the file out and an outsider downloads it. Outside downloads are labelled `download:<gateway>`; the tree's evaluation leaves them out, and the connector skips public-link requests (they belong to the network side).
- Smoke check (`net-smoke2`, 30 episodes): all 18 outside downloads appear in the access log and are linked to a Zeek flow with the same byte count.

- **Network detector** (`netdetect.py`): every transfer that sent file data out gets its destination, size, file, owner and tags. Five one-sentence rules (R1 confidential file to an unapproved outside address, R2 large transfer to a never-seen outside address, R3 an owner's outside volume in an hour far above normal, R4 sensitive file outside at night, R5 several files to one unapproved outside address within an hour) plus an Isolation Forest. It is **fitted only on a separate run with no leaks** (`fit --run net-base`), then scores a labelled run (`eval --run net-eval`); the approved partner address is a policy setting, not learned.

### First network results (`net-eval`, quick mode, 100 episodes, 19 leaks)

| Per episode | Leaks caught | Precision | Normal episodes alerted |
|---|---|---|---|
| Tree alone | 19/19 | 0.45 | 23/81 |
| Network alone | 18/19 | 0.72 | 7/81 |
| Either alerts | 19/19 | 0.42 | 26/81 |
| **Both agree** | **18/19** | **0.82** | **4/81** |

- The network side cuts the tree's false alarms: normal reads and internal shares of confidential files (the tree's main false alarms) never leave the company, so the network detector stays quiet on them. Requiring both to agree keeps 18 of 19 leaks with about a fifth of the false alarms.
- The missed leak went to the approved partner's address: by design, a policy allow-list is a blind spot.
- **Limits:** quick mode packs the run into about 15 minutes at one hour of the day, so night rules (R4) cannot fire and the one-hour rules (R3, R5) see many episodes at once, which causes most network false alarms. The baseline run is small (35 transfers, 8 to outside addresses). A 24-hour live run is needed for real numbers.
- A bug found and fixed on the way: the baseline window ran two minutes past its end and took in the evaluation run's first transfers. Each run now only counts its own files (file names start with the run name).

### Short live run (`short-base` 1 h + `short-eval` 2 h, 28 Nov 2026, 60 episodes, 19 leaks)

Episodes spread over real time (11:31–14:23), fitted on a separate 1-hour run with no leaks.

| Per episode | Leaks caught | Precision | Normal episodes alerted |
|---|---|---|---|
| Tree alone | 19/19 | 0.63 | 11/41 |
| Network alone | 18/19 | 0.69 | 8/41 |
| Either alerts | 19/19 | 0.50 | 19/41 |
| **Both agree** | **18/19** | **1.00** | **0/41** |

- Tree per action: recall 0.91, precision 0.82 (49 TP, 11 FP, 5 FN). Its false alarms are again normal reads and internal shares of confidential files; the network side raised none on those.
- **Network false alarms** have two causes: the anomaly model flagged 4 ordinary office reads (the baseline had only 12 transfers, 6 to outside addresses, too few to learn normal traffic), and R3 fired on large normal reports sent to the partner. None of them coincided with a tree alert, so "both agree" had none.
- **Missed leak:** again a file sent to the approved partner's address (by design a blind spot of the allow-list); one more leak transfer to the partner was caught only by R3.
- **Limits:** all in daytime, so R4 (night) never fired even for the "night" leak kinds; baseline very small; 60 episodes. The connector ran after the scenario, so the event lag in `summary.json` (median 80 min) is not a live-latency figure (see `day1` for that).

Presentation demo of the network view on three real cases from this run (offline, no Docker): `.venv\Scripts\python cloud\netdemo.py` (Enter between steps; `--no-pause` prints all).

Next: a 24-hour live run with the network view (a full day of baseline as well), then the results in the report.

## Wazuh SIEM (optional, stage 3)

`wazuh/` adds a single-node Wazuh stack that reads the audit log and the model's
alert feed, so rule-based alerts (volume, failed logins, privilege changes, log
tampering) sit next to the model's ML alerts. See `wazuh/README.md`. Not started
or verified yet; the roadmap is in `ROADMAP.md`.

## How the attributes are recovered

| Model attribute | From the cloud |
|---|---|
| Authority | the user's Nextcloud group |
| Through_pwd / Through_pin / Through_MFA | the login lines of the request: password (1 login attempt), app password (2 attempts, used as the PIN analogue), browser login followed by a TOTP success; later requests reuse their client's session method |
| File Operation | accessed → read, written → write, renamed → move, deleted → delete, shared → move |
| Data Modification | 1 for write and delete |
| Confidential Data Access | the file carries the `confidential` tag |
| Confidential File Transfer | a confidential file is shared |
| External Destination | public link, email or federated share → external; share with a user or group → internal |
| Data Sensitivity Level | `sensitivity-low/medium/high` tag (untagged → low) |
| hour | the log entry's time, in local time |

File tags are not written to the audit log, so the connector reads them (and user groups) from the Nextcloud database, as a SIEM enriches events.

## Run

```bash
cd cloud
docker compose up -d
cd ..
.venv\Scripts\python cloud\setup.py
.venv\Scripts\python cloud\scenario.py --run smoke --episodes 30 --mode now     # quick check
.venv\Scripts\python cloud\connector.py --run smoke
.venv\Scripts\python cloud\evaluate.py --run smoke
```

## The 24-hour live run

```bash
powershell -ExecutionPolicy Bypass -File cloud\run.ps1             # starts the scenario and the connector in two windows
powershell -ExecutionPolicy Bypass -File cloud\run.ps1 -Resume     # continues after a pause or a restart
.venv\Scripts\python cloud\evaluate.py --run day1                 # after the scenario window prints "done"
```

- **Pause:** Ctrl+C in both windows (scenario first). Resume with `-Resume`. A restart of the PC is fine too: open Docker Desktop, wait for "Engine running", then resume.
- Episodes whose planned time passed during a pause move to the same time of day on a later day, so their `hour` stays as planned; the run gets longer by the length of the pause.
- The connector replays the log from the start after a restart (to rebuild login sessions) and never scores a request twice. It stops by itself when the run has finished.
- The PC must not sleep while the run is going.

Credentials are generated into `cloud/.env` and `cloud/.state.json`; both stay out of git.
