---
layout: default
title: Phase 05 — Detection Engineering and Incident Response
---

# Phase 05 — Detection Engineering and Incident Response

**Platform:** Microsoft Azure / Microsoft Sentinel  
**Workspace:** `sentinellab-law`  
**Windows endpoint:** `sentinel-win-vm`  
**Primary table:** `SecurityEvent`  
**Focus:** Scheduled analytics rules, alert and incident generation, incident triage, authentication detection scenarios and process investigation.

## Phase objective

Configure and validate a Sentinel analytics rule, investigate the resulting incidents, and review the five detection scenarios in the user's SOC Analyst L1 roadmap. This report distinguishes confirmed lab activity from suspicious or unverified activity. It follows the roadmap's three parts and does not introduce extra roadmap topics.

1. **Part 1 — Analytics Rules:** scheduled rules, query-based detection, thresholds, entity mapping, alert creation and incident generation.
2. **Part 2 — Incident Response:** incident investigation, alert analysis, user/host review, severity, false-positive handling, L2 escalation considerations and closure.
3. **Part 3 — Detection Scenarios:** brute-force detection, suspicious PowerShell, suspicious RDP, account compromise and malware detection.

## Lab environment

| Component | Observed value |
|---|---|
| SIEM | Microsoft Sentinel |
| Log Analytics workspace | `sentinellab-law` |
| Windows endpoint | `sentinel-win-vm` |
| Main event table | `SecurityEvent` |
| Alert table | `SecurityAlert` |
| Incident table | `SecurityIncident` |
| Analytics rule | `Multiple Failed Logins Detection` |
| Detection window | 5 minutes |
| Rule threshold | 5 or more failed logons |

## Curated SOC L1 KQL reference

A short reusable query set is provided in [SOC-L1-Core-Queries.kql](SOC-L1-Core-Queries.kql). It covers failed-logon thresholding, PowerShell process review, RDP authentication, account/group changes and incident summaries. These are reference queries; validate the schema and time window in the target workspace before production use. They are not presented as additional lab executions.

## Investigation principles

- Event ID 4625 is a failed logon; Event ID 4624 is a successful logon; Event ID 4688 records process creation; Event ID 4740 relates to account lockout.
- A high count of 4625 events is a suspicious pattern, not proof of compromise.
- Logon Type 10 is RemoteInteractive and is commonly associated with RDP. Interpret it with the account, source, host and lab context.
- A query returning no rows means no matching records were found under that query's filters and time range; it does not prove the activity never occurred.
- User-confirmed lab activity is classified as benign only for the specific activity/IP the user confirmed. Do not generalize that conclusion to other source IPs.
- Public GitHub publication requires review/redaction of tenant/account details and public IP addresses visible in screenshots.

## Contents

- [Part 1 — Analytics Rules](#part-1--analytics-rules)
- [Part 2 — Incident Response](#part-2--incident-response)
- [Part 3 — Detection Scenarios](#part-3--detection-scenarios)
- [KQL query collection](queries.kql)
- [Curated SOC L1 core KQL reference](SOC-L1-Core-Queries.kql)
- [Evidence register](#evidence-register)
- [Final phase status](#final-phase-status)

---

# Part 1 — Analytics Rules

## 1.1 Scheduled analytics rule and query-based detection

A scheduled analytics rule named **Multiple Failed Logins Detection** was configured in Microsoft Sentinel. The rule uses Windows Security Event ID 4625 and groups failed logons into five-minute bins.

```kql
SecurityEvent
| where EventID == 4625
| where TimeGenerated >= ago(1h)
| summarize FailedAttempts = count(),
            FirstSeen = min(TimeGenerated),
            LastSeen = max(TimeGenerated)
    by Account, IpAddress, Computer,
       TimeWindow = bin(TimeGenerated, 5m)
| where FailedAttempts >= 5
| project TimeWindow, Account, IpAddress, Computer,
          FailedAttempts, FirstSeen, LastSeen
| order by FailedAttempts desc
```

**Recorded configuration:**

| Property | Configuration |
|---|---|
| Rule name | Multiple Failed Logins Detection |
| Severity | Medium |
| MITRE tactic | Credential Access |
| Technique | T1110 — Brute Force |
| Run frequency | Every 5 minutes |
| Query period | Last 30 minutes |
| Alert threshold | More than 0 query results |
| Incident creation | Enabled |
| Event grouping | Create an alert for each event |
| Alert grouping | Disabled |
| Rule status | Enabled |

![Scheduled rule configuration](Images/Part-1-Analytics-Rules/P1-01-scheduled-rule-configuration.png)

![Rule query review](Images/Part-1-Analytics-Rules/P1-02-rule-query-review.png)

## 1.2 Threshold validation

The rule threshold is **five or more failed logons in a five-minute time bin**, grouped by account, source IP and computer. The captured validation showed a group of six failed logons for `MicrosoftAccount\sentinellab` from `223.181.106.110` on `sentinel-win-vm` in a five-minute bin. Separate validation screenshots show groups below the threshold; below-threshold events are not automatically benign.

![Five-minute failed-login bins](Images/Part-1-Analytics-Rules/P1-03-failed-login-five-minute-bins.png)

![Below-threshold groups](Images/Part-1-Analytics-Rules/P1-04-below-threshold-groups.png)

![Five-minute threshold validation](Images/Part-1-Analytics-Rules/P1-07-five-minute-threshold-validation.png)

## 1.3 Entity mapping and custom alert details

The corrected saved review screenshot shows these entity mappings:

| Entity | Identifier | Query field |
|---|---|---|
| Account | Name | `Account` |
| IP | Address | `IpAddress` |
| Host | HostName | `Computer` |

The earlier review capture showed the Host value incorrectly mapped to `Account`; the subsequent corrected review capture shows `Computer`. The corrected mapping is the configuration represented here.

Custom details recorded: `FailedAttempts`, `DetectionWindow` (mapped from `TimeWindow`), `FirstSeen` and `LastSeen`.

Alert name: **Multiple Failed Logins Detected**. Description: **Five or more failed login attempts detected within a five-minute window.**

![Corrected entity mapping and custom details](Images/Part-1-Analytics-Rules/P1-05-corrected-entity-mapping.png)

## 1.4 Alert and incident generation

The scheduled rule generated Sentinel incidents. The supplied evidence includes incident #5, titled **Multiple Failed Logins Detected**, and a separate incident #2264 investigation in Part 2. Do not confuse these incident records or assume their source IPs are identical.

![Generated incident evidence](Images/Part-1-Analytics-Rules/P1-06-generated-incident-005.png)

## 1.5 Alert-volume tuning note

The alert summary showed repeated `Multiple Failed Logins Detected` alerts (2,261 and 4 in the displayed aggregation). These are alert-record counts, not proof of an equal number of unique attacks. The repeated volume indicates that grouping, suppression and threshold tuning deserve review before production use.

**Part 1 result:** The scheduled rule, query, threshold, corrected entity mapping, alert details and incident-generation workflow were configured and exercised.

---

# Part 2 — Incident Response

## 2.1 Incident investigation and alert analysis

Incident **#2264**, titled **Multiple Failed Logins Detected**, was investigated. The incident overview showed Medium severity and entities for source IP, account and host. The incident source IP shown in the investigation was `177.104.136.183`; the host was `sentinel-win-vm`; the account was rendered as `-\\Administrator` in the portal.

A detailed review of the source IP showed repeated Event ID 4625 records. Visible examples included Logon Type 3 and failure status/substatus values `0xC000006D` and `0xC0000064`. These indicate failed authentication and an account-name-related failure condition in the reviewed records; they do not prove that an account was compromised.

A separate host query showed one-off failed attempts against several account names from another IP. Those records are additional host context and must not be merged with incident #2264's primary source IP.

![Incident #2264 active overview](Images/Part-2-Incident-Response/P2-01-incident-2264-active-overview.png)

![Incident source-IP event review](Images/Part-2-Incident-Response/P2-02-incident-source-ip-event-review.png)

![Source-IP entity enrichment](Images/Part-2-Incident-Response/P2-03-source-ip-entity-enrichment.png)

## 2.2 User and host investigation

The investigation used Event IDs 4624, 4625, 4688 and 4740 to review authentication, lockout and process activity. A separate 24-hour review filtered activity for `SOC_TestUser`; the screenshots show event details and counts of 3 successful logons (4624), 11 failed logons (4625), 35 process-creation events (4688) and 1 account-lockout event (4740). This is a separate lab-account review, not evidence about incident #2264's source IP.

![SOC_TestUser event review](Images/Part-2-Incident-Response/P2-05-SOC-TestUser-event-review.png)

![SOC_TestUser event counts](Images/Part-2-Incident-Response/P2-06-SOC-TestUser-event-counts.png)

Successful `NT AUTHORITY\SYSTEM` logons with Logon Type 5 in host context are service logons and must not be treated as proof that an external source authenticated successfully.

## 2.3 Incident severity and false-positive assessment

The incident severity shown in the portal was **Medium**. Repeated failed authentication warrants investigation. Severity should be reassessed using account privilege, target criticality, source reputation, event volume, successful-login correlation and business context.

The reviewed lab incident was closed as **BenignPositive — Suspicious but expected** after the user confirmed that the repeated failures in that case were intentionally generated for SOC practice. This classification applies only to the user-confirmed lab activity described in the closure comment. It does not make unrelated IPs or other failed-login groups benign.

## 2.4 Escalation to L2 — decision criteria

No actual L2 escalation was recorded for this lab incident. In a production SOC, escalate when there is evidence of a successful suspicious login after repeated failures, privileged-account targeting, confirmed malicious infrastructure, lateral movement, endpoint compromise, or impact beyond L1 authority. Include the alert, affected account/host, timeline, source IP, supporting events, queries, actions taken and unresolved questions.

## 2.5 Incident closure

The incident closure screenshot shows **Closed** with reason **BenignPositive — Suspicious but expected** and a comment documenting the lab-testing context. This demonstrates the closure workflow and the importance of recording a reason. Do not claim containment or remediation actions that were not performed.

![Incident #2264 closed with documented reason](Images/Part-2-Incident-Response/P2-04-incident-2264-closed.png)

**Part 2 result:** Incident triage, alert analysis, entity review, severity assessment, false-positive reasoning and closure were practiced. L2 escalation was documented as a decision process, not as an action that occurred.

---

# Part 3 — Detection Scenarios

## Scenario 1 — Brute-force detection

**Objective:** Detect repeated failed authentication using Event ID 4625 and the five-minute threshold.

**Observed detection:** `Multiple Failed Logins Detection`, Medium severity, Credential Access / T1110, threshold of five or more failures in a five-minute bin.

**Validation:** A six-event group for `MicrosoftAccount\sentinellab` from `223.181.106.110` on `sentinel-win-vm` met the threshold. Below-threshold groups were also reviewed. The threshold was validated for the captured records; this is not proof of compromise.

**Analyst decision:** The detection condition was met for the test group. Classify an alert only after checking account, source, host, timing and expected activity. Repeated failures alone do not confirm a successful brute-force compromise.

## Scenario 2 — Suspicious PowerShell

The process hunt reviewed Event ID 4688 for PowerShell execution, command-line arguments and parent process context. The seven-day query returned 22 records in the earlier capture. A visible example showed `powershell.exe` launched with `-NoLogo -NoProfile` and a command querying the Windows Device Guard WMI class; the displayed parent process was `cmd.exe`.

A separate filter searched for suspicious command-line indicators such as `-EncodedCommand`, `-enc`, `-WindowStyle Hidden`, `-ExecutionPolicy Bypass`, `DownloadString`, `Invoke-Expression`, `FromBase64String` and `WebClient`. The filtered query returned no matching rows for its selected time range.

**Interpretation:** PowerShell launched by `cmd.exe` is not automatically malicious. The visible command queried Device Guard status and must be assessed in host and administrative context. The filtered query found no matching indicators in its selected range; this is not proof that such activity never occurred.

**Decision:** PowerShell process and command-line context were reviewed. No confirmed malicious PowerShell activity was established from the available evidence.

![PowerShell process detail](Images/Part-3-Detection-Scenarios/P3-S2-PowerShell-process-detail.png)

![PowerShell process results](Images/Part-3-Detection-Scenarios/P3-S2-PowerShell-process-results.png)

![Suspicious command-line filter returned no rows](Images/Part-3-Detection-Scenarios/P3-S2-suspicious-command-filter-no-results.png)

## Scenario 3 — Suspicious RDP login

**Objective:** Review successful and failed RemoteInteractive logons using Event IDs 4624 and 4625 with Logon Type 10.

The 15-day summary query returned four Event ID 4624 / Logon Type 10 groups, associated with `sentinellab` and `SOC_TestUser` on `sentinel-win-vm`. The displayed source addresses included `223.181.106.76`, `223.181.106.110` and `223.181.106.143`. A separate failed-logon query for Event ID 4625 / Logon Type 10 returned no matching records for the selected 15-day period.

The user confirmed that the four RDP connections represented in the earlier investigation were generated for Azure lab testing. This user confirmation applies to those lab connections only.

**Decision:** Benign — authorized lab activity for the user-confirmed RDP test connections. No containment was required. The absence of matching failed Type 10 rows is scoped to the query and time window.

![RDP Logon Type 10 summary](Images/Part-3-Detection-Scenarios/P3-S3-RDP-logon-type-10-summary.png)

![RDP successful-logon details](Images/Part-3-Detection-Scenarios/P3-S3-RDP-successful-logon-details.png)

## Scenario 4 — Account compromise

**Objective:** Correlate failed authentication, target-account breadth and successful logons to identify possible account compromise.

The 15-day account summary returned many account/computer groups. Visible high-failure examples included `-\\Administrator`, `.\\administrator`, `.\\admin`, `RX3\\Admin`, `RX3\\Administrator`, `.\\user` and `.\\pc`; the displayed successful-login counts for those rows were zero. A source-IP grouping showed multiple IPs targeting one or more account names. A separate successful-login correlation query was used to check whether any of the reviewed source IPs also appeared in successful logons.

**Important interpretation:** High failed-login counts and multiple targeted account names are suspicious patterns, not proof of compromise. The successful-logon correlation must be read with its exact filters and period; it must not be conflated with the separate incident #2264 investigation. The user confirmed their own lab IP activity in the earlier review; other source IPs remain unverified unless independently confirmed.

**Decision:** No successful Administrator compromise was established by the reviewed queries. Unconfirmed high-volume sources remain suspicious/unverified and would warrant continued investigation or L2 escalation in a production environment.

![Account success/failure correlation](Images/Part-3-Detection-Scenarios/P3-S4-account-success-failure-correlation.png)

![Source IP and targeted-account summary](Images/Part-3-Detection-Scenarios/P3-S4-source-IP-target-account-summary.png)

![Successful-logon correlation](Images/Part-3-Detection-Scenarios/P3-S4-successful-logon-correlation.png)

## Scenario 5 — Malware detection

**Objective:** Determine whether malware-related alerts were available in the Sentinel alert data reviewed.

A 30-day workspace table inventory showed `SecurityEvent` (39,411), `SecurityIncident` (2,272) and `SecurityAlert` (2,265), among other tables. The alert summary showed two rows for `Azure Sentinel` / `ASI Scheduled Alerts` / `Multiple Failed Logins Detected`, with counts 2,261 and 4. These are counts for the displayed alert aggregation, not unique attacks.

No malware-specific alert was identified in the reviewed alert data. Defender malware telemetry was not confirmed by these results.

**Decision:** No matching malware alert was found in the searched data. This does not mean the endpoint is malware-free and does not prove Defender is disconnected. It means the reviewed Sentinel alert records did not show a malware-specific alert.

**Response / next steps:** Verify Defender for Endpoint onboarding, licensing, supported connector configuration and endpoint telemetry in the dedicated Defender phase. Do not create or claim a malware detection alert without actual evidence.

![Workspace table inventory](Images/Part-3-Detection-Scenarios/P3-S5-workspace-table-inventory.png)

![Security alert summary](Images/Part-3-Detection-Scenarios/P3-S5-security-alert-summary.png)

---

# KQL query collection

Reusable detection and investigation queries are stored in [queries.kql](queries.kql). Preserve each query's exact filters and time range when comparing its output with the associated screenshot. A result from a 24-hour query must not be described as a 15-day or 30-day finding.

# Evidence register

| Evidence ID | Screenshot | Roadmap match / what it proves |
|---|---|---|
| P1-01 | `P1-01-scheduled-rule-configuration.png` | Scheduled analytics rule wizard and rule configuration |
| P1-02 | `P1-02-rule-query-review.png` | Detection query review |
| P1-03 | `P1-03-failed-login-five-minute-bins.png` | Failed logons grouped into five-minute bins |
| P1-04 | `P1-04-below-threshold-groups.png` | Groups below the five-event threshold; not automatically benign |
| P1-05 | `P1-05-corrected-entity-mapping.png` | Corrected Account, IP and Host mapping; HostName maps to `Computer` |
| P1-06 | `P1-06-generated-incident-005.png` | Incident generated by the detection rule |
| P1-07 | `P1-07-five-minute-threshold-validation.png` | Query result validating the five-minute threshold |
| P2-01 to P2-04 | Existing incident #2264 screenshots | Active incident, source-IP event review, entity enrichment and documented closure |
| P2-05 | `P2-05-SOC-TestUser-event-review.png` | Separate 24-hour SOC_TestUser event review |
| P2-06 | `P2-06-SOC-TestUser-event-counts.png` | Counts for 4624, 4625, 4688 and 4740 in that separate review |
| P3-S2 | Three PowerShell screenshots | Process hunt, parent/command-line context and no-match suspicious-switch query |
| P3-S3 | Two RDP screenshots | 15-day Logon Type 10 summary and successful-logon detail |
| P3-S4 | Three account-compromise screenshots | Account success/failure correlation, source-IP target-account summary and successful-login correlation |
| P3-S5 | Two alert/malware screenshots | 30-day table inventory and alert-source summary; no malware alert identified |

## Screenshot selection note

This package deliberately includes a small set of evidence screenshots selected from the larger screenshot collection. Duplicate query tabs, repeated result views and screenshots that did not add a distinct proof point were excluded. The evidence files are organized by the roadmap part and referenced above. The original full screenshot collection is not copied wholesale into the ZIP.

# Skills demonstrated

- Scheduled analytics-rule configuration and KQL-based detection
- Threshold validation and entity mapping
- Alert and incident generation
- Incident triage, alert analysis and severity assessment
- User, host and source-IP investigation
- False-positive reasoning, escalation criteria and incident closure
- PowerShell process and command-line review
- RDP logon analysis using Event IDs 4624/4625 and Logon Type 10
- Authentication correlation and cautious account-compromise assessment
- Alert-table inventory and accurate reporting of malware-telemetry limitations

# Final phase status

| Roadmap work item | Status | Evidence / notes |
|---|---|---|
| Part 1 — Analytics Rules | Covered | Scheduled rule, query, threshold, corrected entity mapping, alert and incident generation |
| Part 2 — Incident Response | Practiced and documented | Incident #2264 reviewed and closed with documented benign-positive reason; L2 escalation criteria documented but no actual escalation performed |
| Scenario 1 — Brute-force detection | Validated | Five-minute threshold exercised; no claim of compromise |
| Scenario 2 — Suspicious PowerShell | Reviewed | Process and command-line context reviewed; no confirmed malicious execution established |
| Scenario 3 — Suspicious RDP login | Reviewed | Type 10 logons reviewed; user-confirmed lab activity distinguished from other sources |
| Scenario 4 — Account compromise | Reviewed with caveat | High-volume failed-login sources reviewed; no successful Administrator compromise established; unconfirmed sources remain unverified |
| Scenario 5 — Malware detection | Reviewed with limitation | No malware-specific alert identified in the reviewed Sentinel alert data; Defender malware telemetry not confirmed |
| Evidence package | Selected screenshots included | Essential evidence selected; duplicate screenshots excluded |

**Overall:** Phase 05 is documented against the three parts and five detection scenarios in the supplied roadmap. The report records what was configured, what the queries returned, what was user-confirmed, and what remains unverified. It does not claim an actual L2 escalation, malware detection, containment or remediation where none was evidenced.

## Security and publication note

Before publishing to a public GitHub repository, redact tenant/subscription identifiers, email/account details, public IP addresses and any other identifying information visible in screenshots. This ZIP is a working portfolio package; perform a final privacy review before public upload.
