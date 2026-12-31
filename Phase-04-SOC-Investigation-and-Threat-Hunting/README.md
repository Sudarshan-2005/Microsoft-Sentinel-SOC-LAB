---
layout: default
title: Phase 04 — SOC Investigation and Threat Hunting
---

# Phase 04 – SOC Investigation and Threat Hunting

**Project:** Microsoft Sentinel SOC Analyst Lab  
**Platform:** Microsoft Sentinel + Log Analytics Workspace  
**Endpoint:** Azure Windows VM (`sentinel-win-vm`)  
**Workspace:** `sentinellab-law`  
**Status:** Investigation exercises completed; evidence boundaries and unverified items are explicitly labelled.

## 1. Phase objective

Demonstrate a practical SOC investigation workflow in Microsoft Sentinel using Windows Security Events, threat-intelligence records and KQL. This phase covers authentication investigations, account lifecycle review, process investigation, threat hunting, MITRE ATT&CK mapping and investigation timelines.

## 2. Lab scope and evidence rules

- Windows Security Events were reviewed in the `SecurityEvent` table.
- Threat-intelligence records were reviewed in `ThreatIntelIndicators`.
- `SOC_TestUser` was intentionally created for controlled lab testing.
- The user confirmed that source IP `223.181.106.76` was associated with their own lab testing.
- Times shown in Sentinel screenshots are UTC unless stated otherwise. Queries use the time range visible in the screenshot or an explicit KQL time filter.
- **Screenshot/query matching:** Each query below is copied to match the KQL visible in its linked screenshot. Where a screenshot shows a different follow-up query, it is documented as a separate query rather than being presented as the same execution.
- A query result or event ID alone does not establish malicious activity. Decisions below distinguish controlled benign testing, suspicious activity requiring more validation, and confirmed malicious activity. No confirmed compromise was established in this lab evidence.

## 3. Part 1 – Windows Investigation

### Step 1 – Failed Login Investigation (Event ID 4625)

**Evidence – query and 13-row result:**

![Failed login query and 13 result rows](Images/Part-1-Windows-Investigation/P1-01-Failed-Login-4625-Query.png)

**KQL shown in the screenshot:**
```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4625
| project TimeGenerated, Computer, Account, IpAddress, LogonType, Activity
| order by TimeGenerated desc
```

**Result validation:** The screenshot shows **13 rows** in the selected result set. The reviewed records show `sentinellab`, source IP `223.181.106.76`, and Logon Type 3.

**Additional field inspection:** The following follow-up query was used to inspect failure status, substatus and workstation details. Its screenshot is a separate execution from the 13-row query above.

![Failed login status and workstation detail query/results](Images/Part-1-Windows-Investigation/P1-02-Failed-Login-4625-Results.png)

```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4625
| project TimeGenerated, Account, IpAddress, LogonType, Status, SubStatus,
          WorkstationName, ProcessName, AuthenticationPackageName
| order by TimeGenerated desc
```

**Finding:** The reviewed failed-login details included Status `0xc000006d` and SubStatus `0xc000006a`. Later controlled tests for `SOC_TestUser` generated 11 failures; some later events showed `0xc0000234` (account locked out).

**Decision:** **Benign lab test** — the user generated the failed logons intentionally and confirmed the source IP belonged to the lab testing activity.

**Response:** In the lab, validate the account, source IP, workstation, logon type and failure codes, then correlate with 4624 and 4740. In a company, verify the user and source device with the asset owner; escalate and follow the account-protection process if the activity is unexpected or continues.

### Step 2 – Successful Login Investigation (Event ID 4624)

![Successful login query and results](Images/Part-1-Windows-Investigation/P1-03-Successful-Login-4624-Results.png)

**KQL shown in the screenshot:**
```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4624
| where Account has "sentinellab"
| project TimeGenerated, Account, IpAddress, LogonType, WorkstationName,
          ProcessName, AuthenticationPackageName
| order by TimeGenerated desc
```

**Result validation:** The screenshot shows **6 records** for `sentinellab`. The visible records include source IP `223.181.106.76` and logon types 3, 7 and 10. The broader unfiltered 4624 query previously returned 91 events in the selected 24-hour window; that is a different query/result set and is not represented by this screenshot.

**Decision:** **Benign lab activity** — the six displayed successful logons were associated with the user's own controlled lab activity; no independent evidence of account compromise was established.

**Response:** In the lab, review account, source IP, logon type, workstation and authentication package. In a company, compare the login with the user's normal location/device and expected access pattern; investigate or escalate unusual successful logons, especially when they follow repeated failures.

### Step 3 – Account Lockout Investigation (Event ID 4740)

![Account lockout in Windows Event Viewer](Images/Part-1-Windows-Investigation/P1-04-Event-Viewer-Account-Lockout-4740.png)

![Account lockout Sentinel query and result](Images/Part-1-Windows-Investigation/P1-05-Sentinel-Account-Lockout-4740.png)

**KQL shown in the Sentinel screenshot:**
```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4740
| project TimeGenerated, Computer, TargetUserName, TargetDomainName
| order by TimeGenerated desc
```

**Result validation:** One lockout record is visible at `2026-12-06 08:21:36 UTC` for `SOC_TestUser` on `sentinel-win-vm`. The local account policy was configured for a threshold of 10 attempts, a 10-minute lockout duration and a 10-minute observation window.

**Important limitation:** Event 4740 does not by itself establish the originating IP address or identify the person responsible. Correlate nearby 4625 events and other authentication evidence.

**Decision:** **Benign lab test** — the locked account was the intentionally created `SOC_TestUser`, and the lockout was generated during the controlled test.

**Response:** In the lab, record the locked account, computer and timestamp, then correlate with 4625. In a company, confirm the user and source host, check for repeated failures across other accounts, and follow the approved account-unlock/escalation procedure only after validating the activity.

### Step 4 – Multiple Failed and Successful Login Correlation

![IP, account, event ID and logon type correlation query and seven result groups](Images/Part-1-Windows-Investigation/P1-06-Multiple-Login-Correlation-Results.png)

**KQL shown in the screenshot:**
```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where IpAddress == "223.181.106.76"
| where EventID in (4624, 4625)
| summarize EventCount = count()
    by Account, EventID, LogonType
| order by EventCount desc
```

**Result validation:** The screenshot shows **7 groups**. The displayed counts include `sentinellab` 4625/type 3 = 13, `SOC_TestUser` 4625/type 3 = 11, `sentinellab` 4624/type 3 = 9, `sentinellab` 4624/type 7 = 3, `SOC_TestUser` 4624/type 3 = 2, and one successful type 10 event for each account. The seven groups reconcile the account/event/logon-type breakdown in the screenshot.

**Decision:** **Benign lab test** — the user confirmed that `223.181.106.76` was the source used for their controlled testing; the grouped pattern is not proof of an external brute-force attack.

**Response:** In the lab, correlate failure/success counts by account and logon type and preserve the query output. In a company, validate the IP's ownership and reputation, compare with expected user/device behavior, inspect the event sequence, and escalate if the source is untrusted or the activity is unauthorized.

### Step 5 – Focused Suspicious Login Correlation for SOC_TestUser

![SOC_TestUser correlation query and 12-event result](Images/Part-1-Windows-Investigation/P1-07-SOC-TestUser-Login-Timeline-Correlation.png)

**KQL shown in the screenshot:**
```kql
SecurityEvent
| where TimeGenerated between (
    datetime(2026-12-06 08:20:00) ..
    datetime(2026-12-06 08:22:00)
)
| where EventID in (4624, 4625, 4740)
| where Account contains "SOC_TestUser"
    or TargetUserName == "SOC_TestUser"
| project TimeGenerated, EventID, Computer,
          Account, TargetUserName, IpAddress, LogonType
| order by TimeGenerated asc
```

**Result validation:** The screenshot shows **12 events** in the two-minute window. The visible sequence contains repeated 4625 events for `SOC_TestUser` from `223.181.106.76`; the 4740 lockout was recorded at `08:21:36 UTC`. The result is a focused account/time-window correlation, not proof of an attacker.

**Decision:** **Benign lab test** — the account and source IP were part of the controlled test, and the lockout was the expected outcome of the test sequence.

**Response:** In the lab, document the time window, account, source IP and lockout event. In a company, validate the user/device, review preceding and following authentication events, check for a successful login after the failures, and escalate if the sequence is not authorized.

### Additional Part 1 practice – Account lifecycle events

These additional account-management events were reviewed beyond the five core steps. Evidence status is stated per event; no success or malicious intent is inferred from an event ID alone.

| Event ID | Meaning | Recorded lab observation | Evidence status |
|---|---|---|---|
| 4720 | User account created | `sentinellab` created `SOC_TestUser`. | Screenshot verified below. |
| 4722 | User account enabled | Recorded as `SOC_TestUser` enabled by `sentinellab`. | **Query only, not visually verified** in the available screenshot set. |
| 4723 | Password change attempt | **No records returned** in the selected 24-hour window. | Retain as no-result observation; no separate result screenshot located. |
| 4724 | Password reset attempt | One event at `08:03:45 UTC`; actor `sentinellab`, target `SOC_TestUser`. This records an attempt; it does not prove the reset succeeded. | Screenshot verified below. |
| 4726 | User account deleted | **No records returned** in the selected 24-hour window. | No-result screenshot verified below. |
| 4728 | Member added to security-enabled global group | One event was returned, but member/group details were unresolved; conclusion remains inconclusive. | Query and raw event screenshot verified below. |
| 4738 | User account changed | Two events for `SOC_TestUser`; one showed OldUacValue `0x15` and NewUacValue `0x14`. | Query and result screenshots verified below. |

**Event 4720 – account creation:**

![4720 query](Images/Part-1-Windows-Investigation/P1-08-Account-Created-4720-Query.png)

![4720 result](Images/Part-1-Windows-Investigation/P1-09-Account-Created-4720-Results.png)

**Event 4724 – password reset attempt:**

![4724 query and result](Images/Part-1-Windows-Investigation/P1-10-Password-Reset-4724-Query-and-Results.png)

**Event 4728 – group membership event:**

![4728 query](Images/Part-1-Windows-Investigation/P1-11-Group-Membership-4728-Query.png)

![4728 raw event result](Images/Part-1-Windows-Investigation/P1-12-Group-Membership-4728-Results.png)

**Event 4738 – account changed:**

![4738 query](Images/Part-1-Windows-Investigation/P1-13-Account-Changed-4738-Query.png)

![4738 result](Images/Part-1-Windows-Investigation/P1-14-Account-Changed-4738-Results.png)

**Event 4726 – no records returned:**

![4726 no results](Images/Part-1-Windows-Investigation/P1-15-Account-Deleted-4726-No-Results.png)

**Account lifecycle KQL used for validation:**
```kql
// Event 4720 – account created
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4720
| project TimeGenerated, Computer, SubjectUserName, TargetUserName, EventData
| order by TimeGenerated desc

// Event 4722 – account enabled (query only, not visually verified)
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4722
| project TimeGenerated, Computer, SubjectUserName, TargetUserName, EventData
| order by TimeGenerated desc

// Event 4723 – no records returned in the selected 24h window
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4723
| project TimeGenerated, Computer, SubjectUserName, TargetUserName, EventData
| order by TimeGenerated desc

// Combined 4723/4724 query shown in screenshot; one 4724 record returned and no 4723 record
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID in (4723, 4724)
| project TimeGenerated, Computer, EventID, Account, TargetUserName, SubjectUserName
| order by TimeGenerated desc

// Event 4726 – no records returned in the selected 24h window
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4726
| project TimeGenerated, Computer, SubjectUserName, TargetUserName, EventData
| order by TimeGenerated desc

// Event 4728 – group membership change
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4728
| project TimeGenerated, EventData
| order by TimeGenerated desc

// Event 4738 – user account changed
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4738
| project TimeGenerated, Computer, EventData
| order by TimeGenerated desc
```

**Interpretation boundary:** The VM was confirmed as a standalone WORKGROUP machine, not domain joined. The 4728 member/group detail could not be resolved; do not claim that a specific user was added to a specific privileged group. The 4724 record shows a password-reset attempt, not necessarily a successful reset.

## 4. Part 2 – Process Investigation

### Step 6 – Windows Process Creation (Event ID 4688)

![4688 process creation query and results](Images/Part-2-Process-Investigation/P2-01-Process-Creation-4688-Initial.png)

**KQL shown in the screenshot:**
```kql
SecurityEvent
| where EventID == 4688
| project TimeGenerated, Computer, Account,
          NewProcessName, Process, CommandLine
| sort by TimeGenerated desc
```

**Time range:** The Sentinel time picker was set to **Last 24 hours** for this screenshot.

**Finding:** Process creation events included `conhost.exe`, `dllhost.exe`, `BfeToolWin8.exe`, `backgroundTaskHost.exe` and `MicrosoftEdgeUpdate.exe`. A process name alone is not enough to determine whether activity is malicious.

### Step 7 – Parent and Child Processes

![Parent-child process results](Images/Part-2-Process-Investigation/P2-03-Parent-Child-Process-Results.png)

![Parent-child query fields](Images/Part-2-Process-Investigation/P2-02-Process-Creation-Parent-Child-Fields.png)

**KQL shown in the P2-02 process-field screenshot:**
```kql
SecurityEvent
| where EventID == 4688
| project TimeGenerated, Account, NewProcessName,
          Process, CommandLine, ParentProcessName
| sort by TimeGenerated desc
```

**KQL shown in the P2-03 parent-child results screenshot:**
```kql
SecurityEvent
| where EventID == 4688
| project TimeGenerated, Computer, Account,
          NewProcessName, ParentProcessName, CommandLine
| sort by TimeGenerated desc
```

**Time range:** Sentinel time picker set to **Last 24 hours**.

**Finding:** Examples included `conhost.exe` with Azure Guest Agent as parent, `dllhost.exe` and `backgroundTaskHost.exe` with `svchost.exe` as parent, and `MicrosoftEdgeUpdate.exe` with Microsoft Edge Update as parent. These are context observations, not a blanket verdict that every process is safe.

**L1 checks:** Validate full path, signer, parent-child relationship, command line, account, timestamp, prevalence and related network/file activity.

### Step 8 – Suspicious PowerShell Activity

![PowerShell process hunt](Images/Part-2-Process-Investigation/P2-04-PowerShell-Process-Hunt.png)

![PowerShell command-line results](Images/Part-2-Process-Investigation/P2-05-PowerShell-CommandLine-Results.png)

![Raw event data inspection](Images/Part-2-Process-Investigation/P2-06-Raw-EventData-Inspection.png)

**KQL shown in the P2-04 PowerShell hunt screenshot:**
```kql
SecurityEvent
| where EventID == 4688
| where NewProcessName has "powershell"
    or NewProcessName has "pwsh"
| project TimeGenerated, Computer, Account,
          NewProcessName, ParentProcessName, CommandLine
| sort by TimeGenerated desc
```

**KQL shown in the P2-05 follow-up results screenshot:**
```kql
SecurityEvent
| where EventID == 4688
| where NewProcessName has "powershell"
| project TimeGenerated, Account, NewProcessName,
          ParentProcessName, CommandLine
| sort by TimeGenerated desc
```

**KQL shown in the P2-06 raw EventData inspection screenshot:**
```kql
SecurityEvent
| where EventID == 4688
| where NewProcessName has "powershell"
| extend EventData = tostring(EventData)
| project TimeGenerated, EventData
| take 5
```

**Finding:** The PowerShell query screenshots show 9 matching process events. Parent processes included `cmd.exe`, `explorer.exe` and `CompatTelRunner.exe`. Some older records did not contain a populated `CommandLine` field. The raw EventData inspection also showed that the older events did not expose useful command-line content in the visible field.

### Step 9 – Command-Line Investigation

![Command-line inventory result screenshot; the query editor is collapsed, so this image is supporting output evidence rather than a query-match screenshot](Images/Part-2-Process-Investigation/P2-14-CommandLine-Inventory.png)

![Command-line logging verified](Images/Part-2-Process-Investigation/P2-13-CommandLine-Logging-Verified.png)

![VM PowerShell event check](Images/Part-2-Process-Investigation/P2-12-VM-PowerShell-Event-Check.png)

![Command line not yet populated in older events](Images/Part-2-Process-Investigation/P2-11-CommandLine-Not-Yet-Populated.png)

![Harmless PowerShell test command](Images/Part-2-Process-Investigation/P2-10-PowerShell-Test-Command.png)

![Registry value check](Images/Part-2-Process-Investigation/P2-09-Registry-Value-Check.png)

![Registry audit path](Images/Part-2-Process-Investigation/P2-08-Registry-Audit-Path.png)

![Local Group Policy Editor unavailable](Images/Part-2-Process-Investigation/P2-07-Local-Group-Policy-Not-Available.png)

**Configuration performed:** Local Group Policy Editor was unavailable on the Windows VM. Command-line process auditing was enabled on the event-generating VM using this registry location:

`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`

DWORD value: `ProcessCreationIncludeCmdLine_Enabled` = `1`.

A harmless PowerShell test process was launched in the Azure VM using:

```powershell
Start-Process powershell.exe -ArgumentList '-NoProfile -Command "Get-Date"'
```

A new 4688 event for `sentinel-win-vm` showed the command line `-NoProfile -Command "Get-Date"`, confirming command-line capture for that new test event.

**KQL shown in the P2-11 older-event check screenshot:**
```kql
SecurityEvent
| where EventID == 4688
| where NewProcessName has "powershell"
| where TimeGenerated > ago(24hr)
| project TimeGenerated, Account,
          NewProcessName, ParentProcessName, CommandLine
| order by TimeGenerated desc
```

**KQL shown in the P2-12 VM PowerShell event check screenshot:**
```kql
SecurityEvent
| where EventID == 4688
| where Computer has "sentinel-win-vm"
| where NewProcessName has "powershell"
| where TimeGenerated > ago(30m)
| project TimeGenerated, Computer, Account,
          NewProcessName, ParentProcessName, CommandLine
| order by TimeGenerated desc
```

**KQL shown in the P2-13 command-line logging verification screenshot:**
```kql
SecurityEvent
| where EventID == 4688
| where Computer has "sentinel-win-vm"
| where NewProcessName has "powershell"
| where TimeGenerated > ago(30m)
| project TimeGenerated, Account,
          NewProcessName, ParentProcessName, CommandLine
| order by TimeGenerated desc
```

**Result validation:** The screenshot shows 9 matching process events and a captured harmless command line: `-NoProfile -Command "Get-Date"`. This confirms command-line capture for the new test event.

**Additional indicator-only query (query-only; no separate screenshot in this package):**
```kql
SecurityEvent
| where EventID == 4688
| where isnotempty(CommandLine)
| where CommandLine has_any (
    "-EncodedCommand", "DownloadString", "IEX",
    "-WindowStyle Hidden", "FromBase64String"
)
| project TimeGenerated, Account, NewProcessName,
          ParentProcessName, CommandLine
| order by TimeGenerated desc
```
**Recorded result:** No matches were returned in the selected time window. This does not prove the system is safe.

**Security note:** Command-line logging can capture sensitive values. Never place passwords, tokens or secrets in command-line arguments.

### Step 10 – Process Timeline Investigation

![Recent process timeline](Images/Part-2-Process-Investigation/P2-16-Process-Timeline-Recent-Events.png)

![Process timeline query and wider results](Images/Part-2-Process-Investigation/P2-15-Process-Timeline-All-Events.png)

**General process timeline KQL shown in the P2-15 screenshot:**
```kql
SecurityEvent
| where EventID == 4688
| where Computer has "sentinel-win-vm"
| project TimeGenerated, Account, NewProcessName,
          ParentProcessName, CommandLine
| order by TimeGenerated asc
```

**Focused recent process timeline KQL shown in the P2-16 screenshot:**
```kql
SecurityEvent
| where EventID == 4688
| where Computer has "sentinel-win-vm"
| where TimeGenerated > ago(30m)
| project TimeGenerated, Account, NewProcessName,
          ParentProcessName, CommandLine
| order by TimeGenerated asc
```

**Finding:** A general 4688 query returned 953 events; the focused last-30-minute query returned 116 events. `conhost.exe` and `OpenConsole.exe` were among the observed processes, with parents including `powershell.exe` and `svchost.exe`. Not every event was individually validated.

## 5. Part 3 – Threat Hunting

### Step 11 – IOC Hunting

![Training IOC lookup results](Images/Part-3-Threat-Hunting/P3-01-IOC-Hunting-Results.png)

![Training IOC detail query and result](Images/Part-3-Threat-Hunting/P3-02-IOC-Details.png)

**KQL shown in the IOC lookup screenshot:**
```kql
ThreatIntelIndicators
| where ObservableValue == "203.0.113.7"
```

**KQL shown in the IOC detail screenshot:**
```kql
ThreatIntelIndicators
| where ObservableValue == "203.0.113.7"
| project TimeGenerated, ObservableValue, ThreatType,
          Confidence, Description, SourceSystem
```

**Finding:** Two records were returned for `203.0.113.7`. Confidence was empty in the visible row and SourceSystem was Microsoft Sentinel. `203.0.113.7` belongs to the TEST-NET-3 documentation range and was used as a training indicator. Its presence in the threat-intelligence table does not prove the VM communicated with it.

**Decision:** **Benign training data** — the indicator is a documentation-range address used as a lab IOC; no endpoint communication was demonstrated by this lookup.

**Response:** In the lab, inspect the indicator metadata and record its source/confidence limitations. In a company, validate the IOC with trusted intelligence, search endpoint/network telemetry for actual connections, and only block or contain after confirming the indicator and impact.

### Step 12 – Suspicious IP Hunting

![Suspicious IP correlation query and results](Images/Part-3-Threat-Hunting/P3-03-Suspicious-IP-Correlation.png)

**KQL shown in the screenshot:**
```kql
SecurityEvent
| where EventID in (4624, 4625)
| where IpAddress == "223.181.106.76"
| summarize EventCount=count()
    by IpAddress, Account, EventID
| order by EventCount desc
```

**Finding:** Four groups were returned: `sentinellab` 4624 = 14; `sentinellab` 4625 = 13; `SOC_TestUser` 4625 = 11; `SOC_TestUser` 4624 = 3. The user confirmed that the IP was associated with their own lab tests.

**Decision:** **Benign lab test** — the source IP was confirmed by the user as the lab testing source; the summarized authentication events do not independently prove an attack.

**Response:** In the lab, document the four groups and correlate them with the account/time-window investigation. In a company, establish IP ownership, check reputation and asset context, correlate successful and failed authentication, and escalate if the source is unexpected.

### Step 13 – Suspicious User Activity

![Suspicious user activity query and results](Images/Part-3-Threat-Hunting/P3-04-Suspicious-User-Activity.png)

**KQL shown in the screenshot:**
```kql
SecurityEvent
| where EventID in (4624, 4625, 4740)
| where TimeGenerated > ago(24h)
| summarize EventCount=count()
    by Account, Computer, EventID
| order by EventCount desc
```

**Finding:** The reviewed summary included `NT AUTHORITY\SYSTEM` 4624 = 77, `sentinellab` 4624 = 14, `sentinellab` 4625 = 13, `SOC_TestUser` 4625 = 11 and `SOC_TestUser` 4624 = 3. The activity was consistent with the controlled lab work; no compromise was confirmed.

**Decision:** **Benign lab activity** — the notable account events were associated with the intentionally created test account and controlled authentication testing.

**Response:** In the lab, identify accounts with unusually high failure/lockout counts and correlate with host/time. In a company, validate account ownership and expected behavior, review adjacent events and escalate anomalous activity for L2 investigation.

### Step 14 – MITRE ATT&CK Mapping

The table below contains only techniques mapped to behaviors represented in the lab evidence. Mapping a behavior to a technique does **not** mean the behavior was malicious or that the technique was confirmed as an attack.

| MITRE ID | Technique | Evidence basis | Mapping status |
|---|---|---|---|
| T1110 | Brute Force | Repeated 4625 failures and the controlled lockout sequence in Steps 1, 3, 4 and 5. | Observed lab behavior; benign controlled test. |
| T1059.001 | PowerShell | PowerShell process creation in Step 8 and the harmless `Get-Date` command-line test in Step 9. | Observed lab behavior; no malicious PowerShell command confirmed. |
| T1098 | Account Manipulation | Account lifecycle event review (4720, 4722, 4724, 4728 and 4738) in Part 1. | Candidate mapping for account-management activity; not proof of malicious manipulation. |

**Removed from observed techniques:** T1566 (Phishing) and T1046 (Network Service Discovery) are not listed as observed because the Phase 04 evidence does not demonstrate those behaviors.

**Decision:** **Mapping exercise only** — the mapped techniques describe observed or reviewed lab behaviors; they are not a confirmed malicious incident.

**Response:** In the lab, retain only mappings supported by event evidence and label benign test behavior accurately. In a company, map only validated behaviors, preserve the underlying event/query evidence, and avoid assigning techniques based solely on an alert title or assumption.

### Step 15 – Investigation Timeline Creation

![SOC_TestUser event distribution](Images/Part-3-Threat-Hunting/P3-07-SOC-TestUser-Event-Counts.png)

![SOC_TestUser timeline](Images/Part-3-Threat-Hunting/P3-06-SOC-TestUser-Timeline.png)

![General investigation timeline](Images/Part-3-Threat-Hunting/P3-05-General-Investigation-Timeline.png)

**KQL shown in the general timeline screenshot:**
```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID in (4624, 4625, 4688, 4740)
| project TimeGenerated, Computer, Account, EventID,
          IpAddress, NewProcessName, ParentProcessName, CommandLine
| order by TimeGenerated asc
```

**KQL shown in the SOC_TestUser timeline screenshot:**
```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where Account has "SOC_TestUser"
| where EventID in (4624, 4625, 4740, 4688)
| project TimeGenerated, Account, EventID, IpAddress,
          NewProcessName, ParentProcessName, CommandLine
| order by TimeGenerated asc
```

**KQL shown in the SOC_TestUser event-count screenshot:**
```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where Account has "SOC_TestUser"
| where EventID in (4624, 4625, 4740, 4688)
| summarize EventCount=count() by EventID
| order by EventID asc
```

**Finding:** The `SOC_TestUser` timeline returned 50 events: 4624 = 3, 4625 = 11, 4688 = 35 and 4740 = 1. The 35 process-creation records were not individually validated; the count is not a claim that all processes were safe or malicious.

**Decision:** **Benign lab test sequence** — the timeline combines the intentionally generated authentication tests and account lockout with process events; no confirmed compromise was established.

**Response:** In the lab, preserve the chronological query output and correlate event IDs, account, host and IP. In a company, build a UTC timeline, retain the original event details, identify gaps, validate each material event and escalate unresolved suspicious behavior.

## 6. One-page investigation summary – Entire Phase 04

This is the summary for the **whole Phase 04 project**. Each investigation name includes the matching query/screenshot reference. Step 14 is a cross-reference mapping of the evidence shown in the linked investigation steps, not a separate event query.

| Investigation (query / screenshot evidence) | Time | Account | Decision | MITRE ID |
|---|---|---|---|---|
| Step 1 – Failed logons (Q1 / P1-01; detail Q1a / P1-02) | 06:52:25–06:52:39 UTC; 13 rows | `sentinellab` | Benign lab test; user confirmed source IP | T1110 |
| Step 2 – Successful logons (Q2 / P1-03) | 06:49:34–06:53:12 UTC; 6 rows | `sentinellab` | Benign lab activity; no compromise evidence | — |
| Step 3 – Lockout (Q3 / P1-04, P1-05) | 08:21:36 UTC | `SOC_TestUser` | Benign controlled lockout | T1110 |
| Step 4 – IP/account correlation (Q4 / P1-06) | 24-hour lookback; 7 groups | `sentinellab`, `SOC_TestUser` | Benign lab test; source IP confirmed by user | T1110 |
| Step 5 – Focused login correlation (Q5 / P1-07) | 08:20–08:22 UTC; 12 events | `SOC_TestUser` | Benign lab test; failures align with lockout test | T1110 |
| Step 11 – IOC lookup (Q11 / P3-01, P3-02) | 24-hour lookback; 2 records | `203.0.113.7` | Benign training IOC; no communication proof | — |
| Step 12 – IP hunting (Q12 / P3-03) | 24-hour lookback; 4 groups | `sentinellab`, `SOC_TestUser` | Benign lab test; IP confirmed by user | T1110 (context) |
| Step 13 – User activity (Q13 / P3-04) | 24-hour lookback | `sentinellab`, `SOC_TestUser`, SYSTEM | Benign lab activity; counts align with tests | T1110 (context) |
| Step 14 – ATT&CK mapping (cross-ref Q1, Q8, Q9, lifecycle queries / linked screenshots) | Cross-reference of lab evidence | Multiple | Mapping exercise only; not a confirmed attack | T1110, T1059.001, T1098 |
| Step 15 – Investigation timeline (Q15 / P3-05, P3-06, P3-07) | 24-hour lookback; 50 user events | `SOC_TestUser` | Benign lab sequence; process events not individually validated | T1110, T1059.001 (context) |

## 7. Overall conclusion

Phase 04 demonstrates practical investigation of Windows authentication, account lockouts, account lifecycle events, process creation and lineage, PowerShell command-line visibility, IOC/IP/user hunting, MITRE ATT&CK mapping and event timelines in Microsoft Sentinel. The authentication activity was generated as controlled lab testing. The IOC was a training indicator in the TEST-NET-3 documentation range. Process creation counts were not treated as proof that every process was safe or malicious. No confirmed compromise was established by the evidence reviewed.

## 8. SOC Analyst L1 workflow demonstrated

1. Validate event details, query filters and time range.
2. Identify account, host, source IP and event type.
3. Correlate failed logons, successful logons and lockout records.
4. Review process name, parent, path and command line where available.
5. Search related IOC/IP/user activity in the relevant tables.
6. Build a UTC timeline and map only evidence-supported behaviors to ATT&CK.
7. Record the decision, reason, response, evidence limitations and escalation rationale.

## 9. Repository files

- `README.md` – detailed investigation steps, evidence, decisions, responses and phase summary.
- `index.md` – navigation and contents.
- `queries.kql` – reusable queries aligned to screenshot executions.
- `Images/` – selected screenshots organised by investigation part.

## 10. Security and publishing notes

Before publishing to GitHub, review screenshots for public IPs, usernames, subscription/resource identifiers and other personal or sensitive information. Never publish credentials, tokens, private keys or connection strings.
