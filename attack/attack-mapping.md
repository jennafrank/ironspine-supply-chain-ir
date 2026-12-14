# MITRE ATT&CK mapping

Operation IRONSPINE (NovaBridge Analytics) · PW-2026-IS01

From Appendix C of the incident response report. Every technique below is tied
to a numbered finding in section 05, and the evidence for each finding is a
query in [Appendix A](../hunt-queries/IRONSPINE_Appendix_A_queries.kql).

## Mapped techniques

| Tactic | Technique | ID | Evidence |
|---|---|---|---|
| Initial Access | Supply Chain Compromise: Software Supply Chain | T1195.002 | F1 |
| Execution / Persistence | Event Triggered Execution: Python Startup Hooks | T1546.018 | F2 |
| Execution | Command and Scripting Interpreter: Python | T1059.006 | F2, F4 |
| Defense Evasion | Obfuscated Files or Information (base64 payload) | T1027 | F2 |
| Credential Access | Unsecured Credentials: Credentials in Files | T1552.001 | F3, F5 |
| Persistence | Create or Modify System Process: Systemd Service | T1543.002 | F5 |
| Defense Evasion | Masquerading: Match Legitimate Name | T1036.005 | F5, F7 |
| Initial Access / Lateral Movement | Valid Accounts (stolen `app_svc` database login) | T1078 | F6 |
| Discovery | Account Discovery (`pg_roles`, admin accounts) | T1087 | F6 |
| Collection | Data from Information Repositories | T1213 | F6 |
| Collection | Archive Collected Data (gzip, base64) | T1560 | F7 |
| Exfiltration | Exfiltration Over C2 Channel (connections proven, content not) | T1041 | F7 |

T1546.018 is mapped on the basis of published research into this technique.

## Deliberately not mapped

**T1021 Remote Services.** No attacker logon or remote session was found. All
logged logons in the window were four named engineers from 10.7.0.x, and none
for `runner`, `app_svc` or a new account (A-15, A-40).

Service-account SSH is not captured in this telemetry (G10), so this is an
absence of evidence rather than evidence of absence. It is recorded as a gap,
and section 08 tests it: no process on any host shows attacker activity outside
the backdoor's own process tree (A-31, A-32).

**NovaBridge's own pipeline, not the attacker, moved the code to production.**
That is why there is no lateral movement technique here. The 3 minutes 54
seconds between the backdoor running on nb-cicd01 and running on nb-app01 is
the build and deploy time of a routine job, not an attacker crossing a network.

## Detection coverage

Six rules cover the mapped techniques. Full detail, thresholds and validation
status in [detections/README.md](../detections/README.md).

| Rule | Covers | Status |
|---|---|---|
| D1 | T1546.018 | Validated on the incident data |
| D2 | T1059.006, T1027 | Validated on the incident data |
| D3 | T1552.001 | Validated on the incident data |
| D4 | T1543.002, T1036.005 | Validated on the incident data |
| D5 | T1041 | Validated as tested; 7-day lookback untested |
| D6 | T1213, T1087 | Validated as tested; app-account scoping untested |

Techniques with no dedicated rule: **T1195.002** (the supply chain compromise
itself, which is addressed by a pipeline gate rather than a detection) and
**T1078** (valid accounts: the stolen `app_svc` login is indistinguishable from
the 1,779 routine sessions by account alone; D6 catches what that session *did*,
not the login).
