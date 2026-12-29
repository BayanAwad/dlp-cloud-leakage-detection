# Wazuh SIEM for the DLP test lab (stage 3)

Runs a single-node Wazuh stack alongside the Nextcloud lab and reads two logs
the lab already produces, so a rule-based SIEM and the ML model appear in one
dashboard. Needs ~6-8 GB RAM on top of Nextcloud (fine on the 32 GB laptop).

**Status:** the project-specific config here (decoder, rules, manager config)
is written and XML-validated, but the full stack has **not been started and
verified yet**. The rules marked `(verify)` need checking against one real
event, and the cert / indexer-security files below must be added before first
start (see step 1).

## What's here

| File | Purpose |
|---|---|
| `docker-compose.wazuh.yml` | the single-node stack (manager, indexer, dashboard) |
| `config/ossec.conf` | manager config: reads the two logs, file-integrity on the log dir |
| `config/local_decoder.xml` | names the fields in the model-alert and Nextcloud-audit JSON |
| `config/local_rules.xml` | the detection rules (see below) |
| `.env.example` | copy to `.env`, set the admin password |

## How it complements the model

| Layer | Question it answers | Example |
|---|---|---|
| ML model (per event) | is this one action a leak? | a confidential file shared externally |
| Wazuh rules (across events) | too much, too fast, wrong order? | 15 confidential reads in 2 min; 6 failed logins in 1 min; a user added to admin; the audit log deleted |

The two cover different gaps, which is the point of the "defence in depth"
section in the report.

## The rules (`config/local_rules.xml`)

| ID | Level | Fires on |
|---|---|---|
| 100100 | 10 | the model's own leakage alerts (surfaced in Wazuh) |
| 100101 | 5 | the model's review (unmappable) events |
| 100121 | 10 | a burst of file reads from one source (bulk download) |
| 100131 | 10 | repeated failed logins (brute force) |
| 100140 | 12 | a user added to the admin group |
| 100150 | 12 | audit logging disabled (anti-forensics) |

## Setup

1. **Add the standard Wazuh plumbing.** The certs and the indexer security
   config are version-specific boilerplate maintained by Wazuh. Take them from
   the official single-node deployment for the matching version
   (`wazuh/wazuh-docker`, branch `v4.9.2`, folder `single-node/`):
   - copy its `config/wazuh_indexer/wazuh.indexer.yml` and
     `config/wazuh_indexer/internal_users.yml` into `config/` here;
   - run its `generate-indexer-certs.yml` to produce `certs/`.
   The compose file here already references those paths.
2. `copy .env.example .env` and set `WAZUH_PASSWORD`.
3. Start it:
   ```bash
   docker compose -f docker-compose.wazuh.yml up -d
   ```
4. Open the dashboard at https://localhost:5601 (admin / your password) and
   confirm both the model's alerts and Wazuh's rule alerts appear.
5. **Verify the `(verify)` rules:** trigger one failed login, one admin-group
   add, and one audit-disable in the lab, and check the exact Nextcloud message
   wording against `config/local_rules.xml`; adjust the `<field>` matches if
   needed.

## Stop

```bash
docker compose -f docker-compose.wazuh.yml down
```
