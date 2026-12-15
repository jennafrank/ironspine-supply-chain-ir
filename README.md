<p align="center">
  <img src="assets/ironspine-hero.svg" alt="Operation IRONSPINE: a backdoored litellm 1.82.8 release travels from PyPI through the CI/CD pipeline to production and the database, then connects out to the attacker" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Microsoft_Sentinel-e3a33b?style=for-the-badge&logo=microsoftazure&logoColor=1a1a1a&labelColor=e3a33b" alt="Microsoft Sentinel">
  <img src="https://img.shields.io/badge/KQL-e3a33b?style=for-the-badge&logo=azuredataexplorer&logoColor=1a1a1a&labelColor=e3a33b" alt="KQL">
  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-e3a33b?style=for-the-badge&logo=mitre&logoColor=1a1a1a&labelColor=e3a33b" alt="MITRE ATT&CK">
  <img src="https://img.shields.io/badge/Incident_Response-e3a33b?style=for-the-badge&logo=hackthebox&logoColor=1a1a1a&labelColor=e3a33b" alt="Incident Response">
</p>

# Operation IRONSPINE

**A backdoored software update rode NovaBridge's own build pipeline into
production in 11 minutes, with nobody reviewing it.** It exposed the passwords
and cloud keys stored on two servers, and the attacker used the database
password to query the customer table, the user accounts table and the list of
active API keys. The report proves that access and is explicit that exfiltration
is unproven: eight outbound connections to the attacker are recorded, but the
logs do not capture their size or contents, so treat the data as potentially
exfiltrated and every exposed credential as compromised.

---

## Why this hunt is interesting

- **The trigger fired only in the poisoned environment.** The package dropped a
  `.pth` startup hook, which Python runs whenever an interpreter starts in that
  directory. Two Python processes on the same host in the following two minutes
  did not trigger it. Testing the whole run showed it firing in 2 of 2 Python
  starts launched from the poisoned environments and **0 of 316** shell-launched
  starts. The 7-minute delay was the wait for the job's own test step, not
  attacker patience.
- **The database session was tied to the backdoor by source port, across two
  log sources.** PostgreSQL logged a session from 10.7.0.20 on port 51200;
  the network table showed local port 51200 to 10.7.0.30:5432 opened by
  `sysmon.py` (PID 3070). Same port, two tables, one process. The 3-second
  offset between them is clock skew between the two logs.
- **Every gap was tested against competing explanations**, not just noted. The
  restart-storm theory, the "legitimate LiteLLM endpoint" theory, the
  interactive-intruder theory and the nightly-backup theory each got a query and
  each failed. What survives is in the findings; what could not be resolved is
  listed as a gap.
- **Six detections were run over the hunt window**, with hits *and* false
  positives recorded, including a benign twin query for D3 and an untested
  refinement flagged as untested rather than quietly shipped.

---

## The attack path

```mermaid
flowchart TD
    A["<b>PyPI</b><br/>14:15:25<br/>litellm 1.82.6 → 1.82.8 installed<br/>hash check PASSED"]
    B["<b>nb-cicd01</b> 10.7.0.10<br/>14:22:49<br/>.pth hook fires in pytest<br/>runner credentials read"]
    C["<b>Registry push</b><br/>14:25:38<br/>analytics-api:latest<br/>no security scan ran"]
    D["<b>nb-app01</b> 10.7.0.20<br/>14:26:43<br/>backdoor runs as app_svc<br/>secrets read, sysmon.service planted"]
    E["<b>nb-db01</b> 10.7.0.30<br/>14:28:51<br/>app_svc session from 10.7.0.20<br/>catalogue recon, bulk queries"]
    F["<b>198.51.100[.]44</b><br/>14:35:20<br/>5-connection burst<br/>content UNPROVEN"]

    A -->|"1 second later<br/>pip writes litellm_init.pth"| B
    B -->|"pipeline builds and pushes"| C
    C -->|"deploy-production<br/>11 min 18 s from install"| D
    D -->|"stolen database login<br/>7 s after persistence starts"| E
    E -.->|"overlaps the COPY<br/>and the API key query"| F
    B -.->|"1 connection, 14:24:16"| F
    D -->|"7 connections"| F

    style A fill:#e3a33b,stroke:#1a1a1a,stroke-width:2px,color:#1a1a1a
    style B fill:#f0d9a8,stroke:#1a1a1a,color:#1a1a1a
    style C fill:#f0d9a8,stroke:#1a1a1a,color:#1a1a1a
    style D fill:#f0d9a8,stroke:#1a1a1a,color:#1a1a1a
    style E fill:#f0d9a8,stroke:#1a1a1a,color:#1a1a1a
    style F fill:#c94f4f,stroke:#1a1a1a,stroke-width:2px,color:#ffffff
```

All times UTC, 24 October 2026. Dwell time was about 45 minutes from install and
37 from first execution. The connection burst ended roughly 24 minutes before
anyone noticed.

---

## Key findings

| # | Finding | Confidence |
|---|---|---|
| **F1** | An unattended update job installed the backdoored `litellm` release, and the integrity check passed it, because the attacker published through the project's genuine PyPI account | High |
| **F2** | The package dropped a `.pth` startup hook that ran the backdoor the next time Python started in that environment | High on the pattern · Medium on the environment mechanism |
| **F3** | On the build server the backdoor read the runner's cloud, registry and Git credentials, then contacted the attacker | Medium that the files held usable credentials (output not logged) |
| **F4** | NovaBridge's own pipeline carried the backdoor to production in 11 minutes 18 seconds; no attacker lateral movement was observed | High |
| **F5** | In production the backdoor read the application's secrets and installed itself as a user service disguised as `sysmon` | High |
| **F6** | The attacker used the stolen database login from nb-app01 to map the database and query customer data and API keys | High |
| **F7** | Data was staged, and the servers connected to the attacker eight times; what left is unproven | High on the channel being used · Medium that query results were in it |

Confidence is given on interpretations only, not on what the logs plainly show.

---

## Detections

Six Sentinel analytics rules, each run over the hunt window before being written
up. Full logic, thresholds, false-positive notes and deployment guidance in
**[detections/](detections/)**.

| # | Rule | ATT&CK | Hits | False positives | Status |
|---|---|---|---|---|---|
| [D1](detections/kql/D1_pth_in_site_packages.kql) | `.pth` in site-packages | T1546.018 | 1 | 0 | Validated on incident data |
| [D2](detections/kql/D2_python_exec_b64decode.kql) | Python running decoded code | T1059.006, T1027 | 2 | 0 | Validated on incident data |
| [D3](detections/kql/D3_python_child_reads_credentials.kql) | Python child reads credentials | T1552.001 | 8 | 0 | Validated on incident data |
| [D4](detections/kql/D4_user_service_by_app_account.kql) | User service by an app account | T1543.002 | 1 | 0 | Validated on incident data |
| [D5](detections/kql/D5_first_seen_external_destination.kql) | First-seen external destination | T1041 | 2 | 0 | Validated on incident data; **7-day lookback untested** |
| [D6](detections/kql/D6_catalogue_or_bulk_export.kql) | Catalogue reads or bulk export | T1213, T1087 | 6 | 0 | Validated on incident data; **app-account scoping untested** |

Nothing fired during the incident itself. The first signal was a resource alert
about 15:00, 37 minutes after the backdoor executed. D1 to D5 would each have
fired 33 to 45 minutes earlier.

D6 misses the plain `SELECT * ... LIMIT` reads, which were 6 of the 12 attacker
statements. That limitation is in the report and is repeated here rather than
rounded off.

---

## What the data could not show

| Gap | Effect |
|---|---|
| **G1** · No bytes, domain or payload on connections | Exfiltration volume and content are unproven. The attacker hostname comes from a proxy alert in the case brief, not from telemetry. The six recorded connections from the persistence process may be a floor rather than a full count, because EDR sensors commonly cap network events per process |
| **G2** · No command output | The `cat` commands on credential files ran; what they printed is not logged. A search of five tables for common secret names returned nothing, so the file contents stay unknown |
| **G5** · No database result sets | What the attacker asked for is known; what came back is not, and nor is whether the statements finished. No disconnection line exists for the session |
| **G10** · No service-account SSH logons | An attacker using the runner's deploy key would not appear in logon telemetry at all. Tested indirectly: no process on any host shows attacker behaviour outside the backdoor's own process tree |

This is why the report says **"accessed"** and **"connected"** rather than
"stolen" and "delivered", and why it is kept that way here.

---

## Automation

**`detections/deploy.ps1`** deploys the ARM template with Az PowerShell. It
takes the subscription, resource group and workspace as parameters, checks the
required Az modules and the workspace exist, runs
`Test-AzResourceGroupDeployment` first, supports `-WhatIf`, and creates the
rules **disabled** unless `-EnableRules` is passed.

**`detections/arm/ironspine-analytics-rules.json`** deploys into an empty
workspace: it creates the three custom tables the rules read, with schemas taken
from the Appendix A queries, then the six rules as Sentinel scheduled analytics
rules, each depending on the tables it reads. Entity mappings, incident grouping
and ATT&CK tactics and techniques are included. Workspace name, location,
retention, enabled state and whether to create the tables are all parameters.

It creates table schemas, not data: nothing lands in them without a data
collection rule. D6 reads the built-in `Syslog` table, which cannot be created
as a custom table and needs the Syslog or AMA connector.

> **Deployed to a live Sentinel workspace on 15 December 2026.** All three
> custom tables and all six rules were created, with the rules **disabled**.
> The tables are empty and no rule has fired in that workspace: this confirms
> the template deploys and the rules are accepted by Sentinel, nothing more.
> Run with `-WhatIf` first.
>
> That deployment found a bug. The first run used alert-rule API version
> `2023-02-01`, which accepts a `subTechniques` field and silently drops it:
> the deployment succeeded and the sub-techniques were simply absent from the
> rules. Moving the six `alertRules` resources to `2025-10-01-preview` and
> redeploying with `-SkipTables` fixed it, and D1 to D4 now show their
> sub-techniques in Sentinel. D5 and D6 map to techniques with none.

<p align="center">
  <img src="assets/sentinel-rules-deployed.png" alt="Microsoft Sentinel Analytics blade listing the six IRONSPINE rules, D1 to D6, all with status Disabled and 0 active rules. The Sub techniques column shows T1059.006 for D2, T1546.018 for D1, T1036.0 plus one more for D4 and T1552.001 for D3, and is empty for D5 and D6." width="100%">
</p>

**CI** (`.github/workflows/validate.yml`) fails the build on:

- any file marked above TLP:CLEAR, including a check that reads the text of
  every committed PDF, because the restricted edition of this report must never
  be published
- any un-defanged external indicator in prose, indicator data or rule metadata
  (KQL is exempt, so queries stay exactly as run)
- YAML that does not lint, or a Sentinel rule missing a required field, a valid
  GUID, an ISO 8601 duration or a well-formed ATT&CK id
- ARM JSON that does not parse, that hardcodes a tenant, subscription or
  workspace identifier, that declares a custom table without a `TimeGenerated`
  column or a `_CL` suffix, or that queries a table it does not depend on
- `deploy.ps1` failing to parse
- any production rule still carrying the hunt's `RunId` filter

---

## The full report and queries

| | |
|---|---|
| **Incident response report** | [IRONSPINE_IR_Report_JennaFrank_v2.7_TLP-CLEAR.pdf](report/IRONSPINE_IR_Report_JennaFrank_v2.7_TLP-CLEAR.pdf) · 42 pages, NIST SP 800-61r3 and SANS PICERL |
| **All 50 hunt queries** | [IRONSPINE_Appendix_A_queries.kql](hunt-queries/IRONSPINE_Appendix_A_queries.kql) · A-1 to A-50, as run |
| **ATT&CK mapping** | [attack/attack-mapping.md](attack/attack-mapping.md) |
| **Indicators** | [iocs/iocs.csv](iocs/iocs.csv) · defanged, with context and confidence |

The queries are published exactly as they were run, so they copy straight into
Sentinel. The external address in them is an RFC 5737 documentation address,
reserved for examples and not routable. The table names are this hunt's own and
must be mapped to yours: see
[detections/README.md](detections/README.md).

---

## Placement and AI use

Placed **3rd on the Log(N) Pacific cyber range, Hunt 31.**

**AI declaration**, matching section 13 of the report: Claude (Anthropic) was my
hunt partner. It helped build and run queries, captured screenshots and drafted
text. I set the leads, chose each pivot and each alternative to test, and
checked every result against the report. I ran A-1 to A-27 myself in my Sentinel
workspace; A-28, A-29 and the revised A-7 were run by Claude in the same
workspace; I ran A-30 to A-50 and captured CAP-29 to CAP-42 myself. The cipher
detail and the upstream root cause come from public reporting, cited in the
report.

---

## About me

Jenna Frank · security operations and detection engineering, focused on
Microsoft Sentinel, KQL and automating the boring half of incident response.

[GitHub](https://github.com/JennaFrank) · [LinkedIn](https://www.linkedin.com/in/jenna-frank-cyber/)

---

<sub>Code and detection content in this repository are MIT licensed. The report
PDF is © 2026 Jenna Frank, all rights reserved. See
[LICENSE](LICENSE). NovaBridge Analytics is a fictional company on the Log(N)
Pacific cyber range; the attack, infrastructure and telemetry are real.</sub>
