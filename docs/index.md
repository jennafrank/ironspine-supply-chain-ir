---
title: Operation IRONSPINE
description: "A backdoored PyPI release rode a build pipeline into production in 11 minutes. Incident response in Microsoft Sentinel with KQL."
---

![Operation IRONSPINE banner: PyPI supply chain compromise, incident response, three hosts, six KQL detections validated, eleven minutes from install to production](assets/ironspine-card.svg)

**Jenna Frank**, security operations and detection engineering · [Portfolio](https://www.JennaFrank.co) · [Repository](https://github.com/jennafrank/ironspine-supply-chain-ir)

---

## In short

An unattended update job at NovaBridge Analytics installed a backdoored release of the `litellm` package. The company's own build pipeline then carried it into production in **11 minutes and 18 seconds**, with nobody reviewing it. The backdoor read the passwords and cloud keys stored on two servers, and the attacker used the stolen database login to query the customer table, the user accounts table and the list of active API keys.

**What I did.** I ran the incident response in Microsoft Sentinel with KQL: 50 queries, a reconstructed timeline across three hosts, seven findings with confidence stated on each interpretation, and six detection rules run over the hunt window before being written up. The write-up follows NIST SP 800-61r3 and SANS PICERL.

**The result.** A 42-page report that proves the access and is explicit about what it cannot prove. Eight outbound connections to the attacker are recorded, but the logs do not capture their size or contents, so the report says **"accessed"** and **"connected"** rather than "stolen" and "delivered". Placed **3rd on the Log(N) Pacific cyber range, Hunt 31.**

---

## The attack path

All times UTC, 24 October 2026.

| Time | Where | What happened |
|---|---|---|
| 14:15:25 | PyPI | `litellm` 1.82.6 → 1.82.8 installed by the weekly dependency-update job. The integrity check **passed**, because the attacker published through the project's genuine PyPI account |
| 14:15:26 | nb-cicd01 | pip writes `litellm_init.pth` into site-packages, one second after install |
| 14:22:49 | nb-cicd01 | The `.pth` hook fires inside pytest; the runner's credentials are read |
| 14:25:38 | Registry | The built image is pushed. **No security scan ran** |
| 14:26:43 | nb-app01 | The backdoor runs as `app_svc`, reads the application secrets and plants a user service disguised as `sysmon` |
| 14:28:51 | nb-db01 | A database session opens from nb-app01 using the stolen login. Catalog recon, then bulk queries |
| 14:35:20 | External | A five-connection burst to the attacker's address. **Content unproven** |

Dwell time was about **45 minutes from install** and **37 from first execution**. The connection burst ended roughly 24 minutes before anyone noticed.

---

## What made this hunt worth writing up

**The trigger fired only in the poisoned environment.** The package dropped a `.pth` startup hook, which Python runs whenever an interpreter starts in that directory. Two Python processes on the same host in the following two minutes did not trigger it. Testing the whole run showed it firing in **2 of 2** Python starts launched from the poisoned environments and **0 of 316** shell-launched starts. The seven-minute delay was the wait for the job's own test step, not attacker patience.

**The database session was tied to the backdoor by source port, across two log sources.** PostgreSQL logged a session from 10.7.0.20 on port 51200; the network table showed local port 51200 to 10.7.0.30:5432 opened by `sysmon.py` (PID 3070). Same port, two tables, one process. The three-second offset between them is clock skew.

**Every gap was tested against competing explanations**, not just noted. The restart-storm theory, the "legitimate LiteLLM endpoint" theory, the interactive-intruder theory and the nightly-backup theory each got a query, and each failed.

**No attacker lateral movement was observed.** NovaBridge's own pipeline moved the code to production, which is why no lateral movement technique is mapped.

---

## Findings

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

Six Microsoft Sentinel scheduled analytics rules, each run over the hunt window before being written up, with hits **and** false positives recorded.

| # | Rule | ATT&CK | Hits | False positives | Status |
|---|---|---|---|---|---|
| D1 | `.pth` in site-packages | T1546.018 | 1 | 0 | Validated on incident data |
| D2 | Python running decoded code | T1059.006, T1027 | 2 | 0 | Validated on incident data |
| D3 | Python child reads credentials | T1552.001 | 8 | 0 | Validated on incident data |
| D4 | User service by an app account | T1543.002 | 1 | 0 | Validated on incident data |
| D5 | First-seen external destination | T1041 | 2 | 0 | Validated on incident data; **7-day lookback untested** |
| D6 | Catalogue reads or bulk export | T1213, T1087 | 6 | 0 | Validated on incident data; **app-account scoping untested** |

Nothing fired during the incident itself. The first signal was a resource alert about 15:00, **37 minutes after the backdoor executed**. D1 to D5 would each have fired 33 to 45 minutes earlier.

D6 misses the plain `SELECT * ... LIMIT` reads, which were 6 of the 12 attacker statements. That limitation is in the report and is repeated here rather than rounded off.

### Deployed, and shipped disabled

The repository ships an ARM template and a PowerShell deployment script. All six rules were deployed to a **lab** Microsoft Sentinel workspace in December 2026. **They ship disabled on purpose:** the template creates the tables empty, so a data source has to be connected and the rules tuned to your own environment before any of them should be enabled. The deployment also found a real bug: API version `2023-02-01` accepts the `subTechniques` field and silently drops it, so the alert rules now use `2025-10-01-preview`.

![Microsoft Sentinel Analytics blade listing the six IRONSPINE rules, D1 to D6, all with status Disabled and 0 active rules. The Sub techniques column shows T1059.006 for D2, T1546.018 for D1, T1036.0 plus one more for D4 and T1552.001 for D3, and is empty for D5 and D6.](assets/sentinel-rules-deployed.png)

*The six rules in a live Sentinel workspace, all disabled, with ATT&CK sub-techniques retained on D1 to D4. D5 and D6 have none by design.*

---

## What the data could not show

| Gap | Effect |
|---|---|
| **G1** · No bytes, domain or payload on connections | Exfiltration volume and content are unproven. The attacker hostname comes from a proxy alert in the case brief, not from telemetry |
| **G2** · No command output | The `cat` commands on credential files ran; what they printed is not logged. A search of five tables for common secret names returned nothing |
| **G5** · No database result sets | What the attacker asked for is known; what came back is not, and nor is whether the statements finished |
| **G10** · No service-account SSH logons | An attacker using the runner's deploy key would not appear in logon telemetry at all. Tested indirectly: no process on any host shows attacker behavior outside the backdoor's own process tree |

---

## How I used AI

Claude (Anthropic) was my hunt partner. It helped build and run queries, captured screenshots and drafted text. I set the leads, chose each pivot and each alternative to test, and checked every result against the report. The full declaration is in the [README](https://github.com/jennafrank/ironspine-supply-chain-ir#placement-and-ai-use).

---

## Read more

- [Full incident response report (PDF)](https://github.com/jennafrank/ironspine-supply-chain-ir/blob/main/report/IRONSPINE_IR_Report_JennaFrank_v2.7_TLP-CLEAR.pdf) · 42 pages, NIST SP 800-61r3 and SANS PICERL
- [All 50 hunt queries](https://github.com/jennafrank/ironspine-supply-chain-ir/blob/main/hunt-queries/IRONSPINE_Appendix_A_queries.kql) · A-1 to A-50, as run
- [Detections D1 to D6](https://github.com/jennafrank/ironspine-supply-chain-ir/tree/main/detections) · logic, thresholds, false-positive notes and deployment guidance
- [ATT&CK mapping](https://github.com/jennafrank/ironspine-supply-chain-ir/blob/main/attack/attack-mapping.md)
- [Repository](https://github.com/jennafrank/ironspine-supply-chain-ir)

[Back to my portfolio](https://www.JennaFrank.co)

<sub>NovaBridge Analytics is a fictional company on the Log(N) Pacific cyber range; the attack, infrastructure and telemetry are real. Code and detection content are MIT licensed; the report PDF is © 2026 Jenna Frank, all rights reserved.</sub>
