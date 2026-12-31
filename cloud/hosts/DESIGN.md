# Employee computers: design, fixed before the test run

Written 2026-12-28, before any run with employee computers was evaluated. The rules
and thresholds below must not be changed after looking at the test run. The result is
reported whether it is better or worse than server + network alone.

## What is added

- Ten simulated employee computers (one container per test user, 10.10.0.101-110).
  Employees now work from their own address instead of the shared office gateway.
- A file sensor on each computer (`sensor.py`, Linux inotify). It records every file
  written or renamed in the work folders and on the removable drive: time, path, size,
  SHA-256, CRC-32 and, for a zip file, the names and CRC-32 of its members. It never
  sees the scenario or its labels.
- A web gateway (`web-proxy`, 10.10.0.20) to two outside sites: the partner's portal
  and a public file-sharing site. It logs who uploaded how much to which site.

The removable drive is a folder (`/media/usb`), not real hardware. The sensor is a
small one of our own, not Wazuh. The users are still played by a program.

## Who detects what

| Detector | Evidence | Set up from |
|---|---|---|
| Server (tree) | audit log | Kaggle training set, unchanged, threshold unchanged |
| Network | transfers out of the cloud, uploads to outside sites | normal-only run |
| Computers | file sensor + which cloud file was downloaded | fixed rules, nothing fitted |

Network rules R1-R5 and the Isolation Forest are unchanged (`netdetect.py`). One rule is
added because there is a new way out:

- R6: an upload of 500 KB or more from a computer to an outside site that is not the
  approved partner. (500 KB is the existing limit of R2, not a new choice.)

Computer rules. "Confidential content" = a file whose hash equals that of a file downloaded
from the cloud and tagged confidential there.

- H1: confidential content was written to the removable drive (also inside a zip)
- H2: confidential content was saved under another name than in the cloud
- H3: confidential content was packed into a zip

## Combinations compared, on the same episodes

- server + network: either one alerts / both agree (as in the earlier tests)
- server + network + computers: any one alerts / at least two agree

## Built-in hard cases

- Normal work that looks like a leak: confidential file taken on USB to an approved
  meeting, renamed copy, zip archive, upload to the partner's portal, ordinary large
  file to a public site.
- Leaks that look normal or leave little trace: an excerpt of a confidential file (its
  hash changes, so H1-H3 cannot see it), a link opened from the approved partner's address.
- Some pairs are identical on purpose (USB for a meeting / USB leak): no detector can
  separate them, only a person who knows the reason. They cap the best possible score.

---

# Result of the pilot (run `host-eval`, 2026-12-28 19:26-19:41)

99 episodes completed, 27 of them leaks (one more failed at login). Network side fitted on
`host-base` (68 normal episodes, only 5 transfers to outside addresses). Rules unchanged.

| Detector | Leaks caught | False alarms | Recall | Precision | F1 | MCC |
|---|---|---|---|---|---|---|
| Server (tree) | 27/27 | 44/72 | 1.000 | 0.380 | 0.551 | 0.385 |
| Network | 11/27 | 6/72 | 0.407 | 0.647 | 0.500 | 0.383 |
| Computers | 12/27 | 10/72 | 0.444 | 0.545 | 0.490 | 0.327 |
| Server and network agree | 11/27 | 3/72 | 0.407 | 0.786 | 0.537 | 0.467 |
| At least two of the three | 22/27 | 13/72 | 0.815 | 0.629 | 0.710 | 0.591 |

How to read it:

- Every episode ran between 19:00 and 20:00. The tree treats evening work on confidential
  files as suspicious, so its recall of 1.000 comes with 44 false alarms.
- The computers caught all 12 USB and zip leaks and none of the others. All 10 of their false
  alarms are normal zips, renamed versions and USB copies for a meeting.
- Missed by "at least two": both excerpts and all three links that were opened from the
  approved partner's address (one of them after an internal hand-over).
- 18 of the 27 leaks are the new kinds that happen on a computer, so this mix favours the
  computer detector. The gain should not be read as a general one.

Reproduce: `scenario_hosts.py`, `connector.py`, then `hostdetect.py eval --run host-eval`;
tables in `reports/cloud/host-eval/`.

---

# Result of the long test (runs `long-base` and `long-eval`, 2026-12-28 to 2026-12-31)

Day 1 (`long-base`, seed 7): 320 normal episodes over 24 hours, used only to fit the network
side (236 transfers, 34 to outside addresses). Day 2 (`long-eval`, seed 42): 320 episodes over
24 hours, 81 of them leaks, evaluated once. Rules, limits and tree unchanged since the pilot.

| Detector | Leaks caught | False alarms | Recall | Precision | F1 | MCC |
|---|---|---|---|---|---|---|
| Server (tree) | 73/81 | 83/239 | 0.901 | 0.468 | 0.616 | 0.482 |
| Network | 47/81 | 8/239 | 0.580 | 0.855 | 0.691 | 0.630 |
| Computers | 27/81 | 30/239 | 0.333 | 0.474 | 0.391 | 0.236 |
| Server and network agree | 46/81 | 1/239 | 0.568 | 0.979 | 0.719 | 0.692 |
| At least two of the three | 65/81 | 26/239 | 0.802 | 0.714 | 0.756 | 0.669 |

- "At least two" has the best F1, "server and network" the best MCC and precision.
- All 19 leaks gained by adding the computers are USB copies; the price is 25 more false alarms.
- Missed by "at least two": 6 excerpts, 6 leaks opened from the approved partner's address, 3 USB
  copies and 1 web upload that the tree did not flag.
- Network rule R1 alone catches 33 leaks without a false alarm, because the scenario never sends a
  confidential file to an unknown receiver in normal work.

Reproduce: `hostdetect.py fit --run long-base`, then `hostdetect.py eval --run long-eval`;
tables in `reports/cloud/long-eval/`.
