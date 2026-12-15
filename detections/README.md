# Detections: D1 to D6

Six Microsoft Sentinel scheduled analytics rules from section 09 of the
Operation IRONSPINE incident response report. Each one was run over the hunt
window before it was written up here, and the result against that data is
recorded below, false positives included.

## Read this before you deploy anything

**1. The table names are the hunt's own.** The ARM template now creates them
for you, so the rules deploy into an empty workspace and resolve. If you are
adapting the rules by hand instead, these are the tables they query: `DeviceProcessEvents_CL`, `DeviceFileEvents_CL`, `DeviceNetworkEvents_CL`,
`PackageAudit_CL`, `CICDPipeline_CL` and `Syslog`. They are kept as they were
run, so the rules match the report exactly. **Creating the tables is not the
same as having data in them**, and if your telemetry already lives in different
tables you still need to map the rules onto those. If you are on Microsoft Defender
XDR, the first three map fairly directly onto `DeviceProcessEvents`,
`DeviceFileEvents` and `DeviceNetworkEvents`, but confirm the column names:
this schema has no `SHA1` and no grandparent process field (G6), and
`DeviceFileEvents_CL` here records file creations but not reads.

One trap worth naming: in this workspace the `Syslog` table carries the run
identifier in **`RunId_CF`**, not `RunId`. If you are adapting the hunt queries
rather than these production rules, that inconsistency will bite you.

**2. Queries are published exactly as they were run.** Indicator literals are
not defanged inside the KQL, so every query in
[`hunt-queries/`](../hunt-queries/IRONSPINE_Appendix_A_queries.kql) and every
rule in [`kql/`](kql/) copies straight into Sentinel and reproduces the hunt.

The external address in them, written `198.51.100[.]44` in prose here, is an
[RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) **TEST-NET-2 documentation
address**. The whole `198.51.100[.]0/24` block is reserved for documentation and
examples and is not routable on the public internet, so publishing it live in
the KQL points nobody at real infrastructure.

Documentation, indicator data and rule metadata still write indicators
defanged, and CI enforces that. The six production rules below are behavioural
and contain no indicator literal at all.

**3. The `RunId` filter is gone.** Every hunt query is scoped to
`RunId == "is-214-20261024"`, the identifier for this hunt run. That filter is
**removed from all six production rules**, along with the fixed October 2026
time window, so the rules evaluate a rolling window instead of one frozen
incident. Where the KQL comments mention `RunId`, they are explaining its
removal, not applying it.

## The rules

Severity, threshold and ATT&CK mapping as in the report. "Against this data"
is the result of running the rule over the hunt window: query window 20 to 26
October, observed telemetry 22 October 14:14 to 24 October 18:59 UTC.

### D1 · Python startup hook (.pth) written into site-packages

| | |
|---|---|
| **ATT&CK** | T1546.018 Event Triggered Execution: Python Startup Hooks |
| **Data source** | `DeviceFileEvents_CL` |
| **Logic** | `FileName endswith ".pth"` and `FolderPath has "site-packages"` |
| **Threshold** | 1 event |
| **Against this data** | 1 hit: `litellm_init.pth`, 14:15:26. 0 false positives. With the production allow-list applied (A-50): still 1 hit, 0 false positives |
| **False positives** | setuptools, pip and virtualenv ship their own `.pth` files. The production rule allow-lists `distutils-precedence.pth`, `easy-install.pth` and `_virtualenv.pth`, which is the refinement tested in A-50 |
| **Status** | **Validated on the incident data** |
| **Hunt queries** | A-16 (as tested), A-50 (production refinement, tested) |

This is the rule that matters most. It fired **7 minutes 23 seconds before the
backdoor first ran** and 11 minutes before the poisoned image reached
production: enough time for a pipeline gate to block the release before a single
credential was read. The gate itself is a recommendation in the report (R4) and
was not tested.

### D2 · Python executing base64-decoded code

| | |
|---|---|
| **ATT&CK** | T1059.006 Python · T1027 Obfuscated Files or Information |
| **Data source** | `DeviceProcessEvents_CL` |
| **Logic** | `FileName =~ "python3"` and command line has both `exec(` and `b64decode` |
| **Threshold** | 1 process |
| **Against this data** | 2 hits: PIDs 3021 (nb-cicd01, `runner`) and 3061 (nb-app01, `app_svc`). 0 false positives |
| **False positives** | None in this estate. Legitimate tooling that decodes and executes inline would fire; none exists here |
| **Status** | **Validated on the incident data** |
| **Hunt query** | A-16 |

This is the backdoor executing, launched by the hook D1 detects.

### D3 · Python child process reading credential files

| | |
|---|---|
| **ATT&CK** | T1552.001 Unsecured Credentials: Credentials in Files |
| **Data source** | `DeviceProcessEvents_CL` |
| **Logic** | parent `python3`, child `cat` on `.aws/credentials`, `.docker/config.json`, `.env` or `.git/config` |
| **Threshold** | 1 read |
| **Against this data** | 8 hits, all children of PIDs 3021 and 3061. 0 false positives |
| **False positives** | Deploy scripts and operators reading `.env` fall outside the rule because of the parent filter, rather than being excluded after the fact |
| **Status** | **Validated on the incident data** |
| **Hunt query** | A-16 |

The parent filter is doing the work. A-16 ran the same file list with a
**non-Python parent** as a benign twin and returned 0 rows, which is what
justifies the filter rather than an exclusion list.

### D4 · User-level systemd service created by an application account

| | |
|---|---|
| **ATT&CK** | T1543.002 Systemd Service · T1036.005 Match Legitimate Name |
| **Data source** | `DeviceProcessEvents_CL`, `DeviceFileEvents_CL` |
| **Logic** | command line has `systemctl --user`, unioned with file creation under `.config/systemd/user/` |
| **Threshold** | 1 process |
| **Against this data** | 1 hit: `app_svc`, 14:27:06. 0 false positives. File arm (A-49): 1 hit, `sysmon.service` written by `python3` on nb-app01, 0 false positives |
| **False positives** | Should not occur on servers at all |
| **Status** | **Validated on the incident data** |
| **Hunt queries** | A-16 (as tested), A-49 (production refinement, tested) |

The service was named after a legitimate Microsoft monitoring tool and lived in
the account's home directory, where system-wide service checks do not look. It
restarts with the user session, which is why the report's containment order is
isolate first, rotate second.

### D5 · First-seen external destination for a host

| | |
|---|---|
| **ATT&CK** | T1041 Exfiltration Over C2 Channel |
| **Data source** | `DeviceNetworkEvents_CL` |
| **Logic** | `RemoteIP` not seen from that host within the lookback. As tested: 24-hour warm-up. Production: 7-day lookback |
| **Threshold** | 1 new host-and-destination pair per host |
| **Against this data** | 2 hits: `198.51.100[.]44` from nb-cicd01 at 14:24:16 and nb-app01 at 14:26:50. 0 false positives. The other 32 pairs all first appear on 22 October, inside the warm-up |
| **False positives** | Provider rotation after the warm-up expires will fire this. Pair it with D2 or D3 before alerting |
| **Status** | **Validated on the incident data, with 2 days of history. The 7-day lookback is UNTESTED** |
| **Hunt query** | A-28 |

First-seen time was the only discriminator available. The attacker's address
matched legitimate provider traffic on port, protocol, path and account; what
separated it was appearing 87 seconds after the first backdoor run, and only
from backdoor PIDs. The hunt data held about two days of history, so the 7-day
lookback written into the production rule could not be validated against it.

The rule excludes `10.0.0.0/8` only, because that is the range this estate used.
Other RFC 1918 ranges and the cloud metadata endpoint `169.254.169.254` are
listed as commented-out exclusions in the KQL for estates that need them.

### D6 · Database catalogue reconnaissance or bulk export

| | |
|---|---|
| **ATT&CK** | T1213 Data from Information Repositories · T1087 Account Discovery |
| **Data source** | `Syslog` (PostgreSQL statement logging) |
| **Logic** | statement contains `information_schema`, `pg_catalog`, `pg_roles`, `pg_stat_user_tables` or `TO STDOUT` |
| **Threshold** | 1 statement |
| **Against this data** | 6 hits, 14:28:55 to 14:35:30, all inside the attacker session. 0 in the baseline, including the nightly `pg_dump` |
| **False positives** | Migrations read the catalogue. Exclude the change window |
| **Status** | **Validated on the incident data. The app-account scoping is UNTESTED** |
| **Hunt query** | A-16 |

**Known limitation, stated in the report:** D6 misses the plain
`SELECT * ... LIMIT` reads, which were **6 of the 12 attacker statements**. It
catches the catalogue reconnaissance and the bulk export, not the
straightforward table reads.

What made it quiet in testing is that the application names its columns, filters
with `WHERE` or parameters, and never touches the system catalogue. These
statements do the opposite. The account alone does not separate them: `app_svc`
from 10.7.0.20 is also the account and host of 1,779 routine sessions. Time,
owning process and first-seen statement text do.

The app-account scoping parses the account out of the PostgreSQL log line
prefix, which is deployment specific. Confirm the regex against your own
`log_line_prefix` before relying on it.

## What fired, and when it would have

Nothing fired during the incident. The first signal was a resource alert about
15:00, **37 minutes after the backdoor first executed**.

The report's own summary: **D1 to D5 would each have fired 33 to 45 minutes
before the alert.** D6 is deliberately outside that claim.

| Rule | First hit in the data | Source of that time |
|---|---|---|
| D1 | 14:15:26 | Stated in the report |
| D2 | PIDs 3021 and 3061 | Rule result gives the PIDs, not a time. PID 3021 ran at 14:22:49 (F2) |
| D3 | children of 3021 and 3061 | Rule result gives the PIDs, not a time. The credential reads ran 14:22:50 to 14:23:07 (F3) |
| D4 | 14:27:06 | Stated in the report |
| D5 | 14:24:16 | Stated in the report |
| D6 | 14:28:55 | Stated in the report |

Where the report gives a rule's first-hit time, it is used directly. For D2 and
D3 it records which processes hit rather than when, so the finding times are
shown instead and labelled as such, rather than being presented as detection
times.

## What the template creates

The ARM template deploys into an empty workspace. It creates three custom
tables, then the six rules, with each rule depending on the tables it reads so
the ordering is handled.

| Table | Columns | Read by |
|---|---|---|
| `DeviceProcessEvents_CL` | 12 | D2, D3, D4 |
| `DeviceFileEvents_CL` | 9 | D1, D4 |
| `DeviceNetworkEvents_CL` | 11 | D5 |

The schemas are taken from the `project` and `where` clauses of the Appendix A
queries, so the columns are the ones the hunt actually used. `SHA1` is included
on `DeviceProcessEvents_CL` and documented as empty throughout the dataset,
which is gap G6 in the report. `RunId` is included because the Appendix A
queries filter on it, even though the production rules do not.

Two limits worth being explicit about:

- **These are table schemas, not data.** Nothing lands in them without a data
  collection rule. Deploying this template gives you rules that resolve and
  validate against real column names; it does not give you events.
- **D6 reads `Syslog`, which is not created here.** `Syslog` is a built-in Log
  Analytics table, so it cannot be deployed as a custom table. It exists in
  every workspace but stays empty until the Syslog or AMA connector is
  configured. D6 therefore has no `dependsOn`.

Pass `-SkipTables` to deploy the rules alone when the tables already exist.

## Deployment

| File | What it is |
|---|---|
| [`kql/`](kql/) | The six rules as standalone KQL, with the logic, status and production changes documented in each file's header |
| [`sentinel/`](sentinel/) | The same six as Sentinel scheduled analytics rules, in Azure-Sentinel repository YAML format, with entity mappings |
| [`arm/ironspine-analytics-rules.json`](arm/ironspine-analytics-rules.json) | One ARM template that deploys all six |
| [`deploy.ps1`](deploy.ps1) | Deploys that template with Az PowerShell |

```powershell
# Show what would happen, change nothing
./deploy.ps1 -SubscriptionId <guid> -ResourceGroupName <rg> `
    -WorkspaceName <workspace> -WhatIf

# Create the tables and deploy all six rules, created DISABLED for review
./deploy.ps1 -SubscriptionId <guid> -ResourceGroupName <rg> `
    -WorkspaceName <workspace>

# Rules only, for a workspace that already has the tables
./deploy.ps1 -SubscriptionId <guid> -ResourceGroupName <rg> `
    -WorkspaceName <workspace> -SkipTables
```

Subscription, resource group and workspace are parameters. No tenant,
subscription or workspace identifier appears anywhere in this repository, and
CI fails the build if a GUID is hardcoded into the template.

Rules are created **disabled** unless you pass `-EnableRules`, so you can map
the table names and review each rule before it starts alerting. The script
refuses to run if the workspace does not exist, and calls
`Test-AzResourceGroupDeployment` before it deploys anything.

> **Status: deployed to a live Sentinel workspace on 15 December 2026.** The
> template created all three custom tables and all six rules, with the rules
> **disabled**. The tables are empty and no rule has fired in that workspace,
> so this establishes that the template deploys cleanly and Sentinel accepts
> the rules: it is not a test of the detection logic, which remains validated
> against the hunt data only. Run with `-WhatIf` first.
>
> **The deployment found a bug worth repeating.** The first run used alert-rule
> API version `2023-02-01`. That version accepts the `subTechniques` field and
> discards it without any error: the deployment reported success and the rules
> arrived in Sentinel with their techniques but no sub-techniques. Changing the
> six `alertRules` resources to `2025-10-01-preview` and redeploying with
> `-SkipTables` fixed it, and D1 to D4 now populate the portal's **Sub
> techniques** column: T1546.018 for D1, T1059.006 for D2, T1552.001 for D3,
> and T1036.005 with T1543.002 for D4. D5 (T1041) and D6 (T1213, T1087) carry
> no sub-techniques by design. The table resources stay on `2022-10-01`.
>
> Everything else is still offline validation, by the checks in
> [`.github/workflows/validate.yml`](../.github/workflows/validate.yml): JSON and
> YAML structure, required Sentinel rule fields, ATT&CK id format, PowerShell
> parsing, no hardcoded identifiers, and no `RunId` filter left in a production
> query.

## Entity mappings

Mapped where the fields exist in this schema.

| Rule | Host | Account | IP | Process | File |
|---|---|---|---|---|---|
| D1 | `DeviceName` | not in table | not in table | `InitiatingProcessId` | `FileName` |
| D2 | `DeviceName` | `AccountName` | not in table | `ProcessId`, `ProcessCommandLine` | not in table |
| D3 | `DeviceName` | `AccountName` | not in table | `ProcessId`, `ProcessCommandLine` | not in table |
| D4 | `DeviceName` | `AccountName` | not in table | `ProcessId` | not in table |
| D5 | `DeviceName` | not mapped | `RemoteIP` | not mapped | not in table |
| D6 | `Computer` | `DbAccount` (parsed, untested) | not in table | not in table | not in table |

`DeviceFileEvents_CL` carries no account column in this schema, so D1 maps Host,
Process and File only. D5 could map the initiating process and account, which the
query does return, but they are left out of the entity mapping because a
first-seen network rule groups by host and address.
