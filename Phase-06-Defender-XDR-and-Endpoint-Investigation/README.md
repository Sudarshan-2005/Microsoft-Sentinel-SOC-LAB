# Phase 06 — Microsoft Defender for Endpoint, Endpoint Investigation & Defender XDR

This phase documents the Defender portal review, endpoint investigation using the Windows SecurityEvent data already collected in Microsoft Sentinel, review of Defender XDR cases, user/device entities, and the Microsoft Defender XDR data connector.

> **Evidence-based status:** The learning and investigation tasks in this phase are complete. This does not mean that Microsoft Defender for Endpoint was fully licensed or that the Windows VM was onboarded to MDE. The project distinguishes Sentinel-collected Windows events from native Defender for Endpoint telemetry. Connector status is recorded separately from successful event ingestion.

## Objectives

- Understand the Microsoft Defender portal and Defender XDR at a high level.
- Review Defender portal cases and alerts without repeating the Phase 05 incident-response exercise.
- Investigate Windows process-creation evidence using Event ID 4688 in Sentinel.
- Record file-investigation visibility limitations where Windows file-access auditing events were unavailable.
- Review case correlation, similar cases, and connected user/device entities.
- Verify the Microsoft Defender XDR connector status and its displayed product-level connection counters in Sentinel.

## Environment

| Item | Value |
|---|---|
| SIEM | Microsoft Sentinel |
| Sentinel workspace | `sentinellab-law` |
| Windows VM | `sentinel-win-vm` |
| Windows log table | `SecurityEvent` |
| Process creation event | Windows Security Event ID `4688` |
| Defender portal tenant label | Independent Learning Project |
| Investigation cases reviewed | `2264`, `2265` |

## Scope and terminology

- **Sentinel endpoint hunting:** Queries against `SecurityEvent` collected from the Windows VM. These are not Microsoft Defender for Endpoint Advanced Hunting results.
- **Defender XDR case review:** Review of cases, alerts, similar cases, and entities visible in the Defender portal.
- **Connector connected:** A portal connection status. It is not, by itself, proof that each product's events are being ingested.
- **Partial device information:** The Defender portal explicitly indicated that `sentinel-win-vm` was not listed in device inventory.

---

# Part 1 — Microsoft Defender for Endpoint

## 1.1 Defender for Endpoint overview

The Microsoft Defender portal Home page was accessible for the Independent Learning Project tenant. The Home dashboard displayed Microsoft Sentinel-related cards and navigation into security capabilities such as threat intelligence and workbooks.

**Result:** Portal access and the general security workspace were reviewed. Portal access alone does not establish that Defender for Endpoint is licensed or configured.

![Defender portal Home overview](Images/06-defender-xdr-home-overview.png)

## 1.2 Device onboarding

The device onboarding workflow was reviewed conceptually. No endpoint was confirmed as onboarded to Microsoft Defender for Endpoint during this phase. The existing Windows VM was used for Sentinel-based log investigation instead.

**Result:** MDE onboarding was not completed or claimed.

## 1.3 Device inventory

The Defender portal did not provide a fully onboarded inventory record for `sentinel-win-vm`. During the Case 2264 asset review, the portal explicitly warned that the device was not listed in inventory and that only partial device information was available. See Part 3, screenshot 11.

**Result:** No full MDE device inventory or device timeline was available for this VM.

## 1.4 Endpoint alerts

The alert `Multiple Failed Logins Detected` was visible in the Defender portal. It was the existing Microsoft Sentinel scheduled detection reviewed earlier in the project, not evidence of a native MDE endpoint detection. Case 2265 showed one alert with Medium severity and Credential Access category (see Part 3, screenshot 09).

**Result:** Existing alert visibility was reviewed; native MDE alert generation was not demonstrated.

## 1.5 Device timeline

The Case 2264 device asset panel provided only partial device information and displayed the inventory warning. A full Defender for Endpoint device timeline was not available because the VM was not listed in device inventory.

**Result:** Full MDE device timeline investigation was not available and is recorded as a limitation.

## 1.6 Advanced Hunting basics

Native Defender Advanced Hunting with MDE-specific tables was not performed because MDE onboarding/licensing was not established for this VM. Process investigation was instead performed using Sentinel's `SecurityEvent` table and is documented in Part 2.

**Result:** Sentinel KQL endpoint hunting was completed; Defender Advanced Hunting is not claimed.

### Part 1 result

**Completed with documented limitations.** The portal was explored and existing case/alert visibility was reviewed. Device onboarding, full device inventory, device timeline, and native MDE Advanced Hunting were not available in this lab configuration.

---

# Part 2 — Endpoint Investigation

This part used Windows Security Events already ingested into the Sentinel workspace. The investigation was limited to the two agreed topics: Process Investigation and File Investigation.

## 2.1 Process Investigation

### Objective

Review Windows process-creation events, identify process paths and parent processes, and perform a cautious legitimacy check on selected system binaries/services.

### KQL — Event ID 4688 process creation

```kusto
SecurityEvent
| where EventID == 4688
| where TimeGenerated >= ago(7d)
| project TimeGenerated,
          Computer,
          Account,
          ParentProcessName,
          NewProcessName,
          CommandLine
| order by TimeGenerated desc
| take 50
```

The query returned process-creation records from `sentinel-win-vm`. The visible results included Windows executables such as `dllhost.exe`, `taskhostw.exe`, `TSTheme.exe`, `svchost.exe`, `LogonUI.exe`, and `RuntimeBroker.exe`. Process names and paths alone do not prove a process is benign; parent process, command line, signer, execution context, and surrounding activity matter.

![Event ID 4688 process creation query](Images/01-process-investigation-event-4688-last-7-days.png)

### Follow-up process review

Additional queries narrowed the review to command-line and process details. The screenshots preserve the queries and their returned rows as observed in the lab. The investigation included review of `sc.exe` activity involving the `hpatchmon` service. The service was observed as Running, Automatic, and hosted through `svchost.exe`; its DLL reference was associated with Windows Hotpatch-related components. The DLL signature check returned **Valid** with a Microsoft Windows signer. This supports a likely benign Windows component interpretation, but the evidence is not treated as absolute proof that every related event is harmless.

![Process investigation follow-up query 1](Images/02-process-investigation-follow-up-query-1.png)

![Process investigation follow-up query 2](Images/03-process-investigation-follow-up-query-2.png)

### PowerShell process review and signature validation

PowerShell process events were reviewed in Sentinel. The observed parent processes included `CompatTelRunner.exe`, `explorer.exe`, and `cmd.exe`. The PowerShell executable's Authenticode status was **Valid**, with the message `Signature verified.` A valid signature supports file authenticity but does not independently prove that a particular PowerShell execution was safe.

![PowerShell executable signature validation](Images/04-powershell-executable-signature-validation.png)

### Additional command-line results

A further Event ID 4688 query filtered records with command lines and executable/script file extensions. The screenshot shows 30 returned records in the query result view. This provides process-launch context; it is not a file-access audit.

![Process command-line results](Images/05-process-investigation-command-line-results.png)

### Process investigation decision

**Decision:** No confirmed malicious process activity was established from the reviewed evidence. The selected Windows components and PowerShell executable signature appeared consistent with expected Windows activity, while the assessment remained limited to the available SecurityEvent telemetry.

**Response:** No service or process changes were made. In a production SOC, the analyst would preserve the event details, validate the process path and signer, examine parent/child relationships and command lines, correlate with endpoint/network evidence, and escalate if suspicious behavior remained unexplained.

## 2.2 File Investigation

### Objective

Determine whether Windows file-access telemetry was available for direct file investigation.

### KQL — Check file/object access events

```kusto
SecurityEvent
| where TimeGenerated >= ago(30d)
| where EventID in (4663, 4656)
| summarize EventCount = count() by EventID
| order by EventID asc
```

**Observed result:** No records were returned for Event IDs `4663` and `4656` in the checked 30-day period.

### Alternative evidence reviewed

The Event ID `4688` process-creation query returned 30 records with command-line information. This can show executable launches and command-line references, but it does not prove that a file was opened, read, modified, or deleted.

### File investigation decision

**Decision:** File-access activity could not be directly verified because no matching 4663/4656 records were available. No claim of confirmed malicious file activity is made. A separate local file hash/signature check was offered but was not required or performed as part of the final scope.

**Response:** Record the telemetry gap. In a production environment, confirm whether Object Access auditing and the relevant audit subcategories are configured, ensure the events are collected by the endpoint agent/DCR, and then repeat the query. Do not infer file access from process-creation events alone.

### Part 2 result

**Completed with limitations.** Process investigation was performed using Event ID 4688. File investigation was attempted, but direct file-access events were unavailable. This limitation is explicitly documented.

---

# Part 3 — Microsoft Defender XDR

The five topics below follow the finalized project roadmap.

## 3.1 Microsoft Defender XDR Overview

The Defender portal Home page was opened successfully. The page displayed the Independent Learning Project tenant and dashboard cards for Microsoft Sentinel, threat intelligence, and workbooks.

**Result:** Unified portal access and overview were verified. This does not establish that all Defender workloads are licensed or enabled.

![Microsoft Defender portal Home](Images/06-defender-xdr-home-overview.png)

## 3.2 Incidents and Alerts

The Defender Cases page showed 500+ items. Case 2265 was reviewed as an example of the existing `Multiple Failed Logins Detected` detection. The case contained one alert, Medium severity, Resolved alert status, and Credential Access category.

![Defender Cases list](Images/07-defender-cases-list.png)

![Case 2265 alert details](Images/09-case-2265-alert-details.png)

**Result:** Case and alert details were reviewed. This alert originated from the Sentinel detection workflow already documented in Phase 05; it is not represented as a native Defender for Endpoint alert.

## 3.3 Incident Correlation

Case 2265 showed **20 similar cases**. The Similar Cases view displayed `Shared alerts: (1)` and `Shared entities: (3)` for the visible related cases. The Alerts artifact view showed **1 Alert** for Case 2265.

![Case 2265 similar cases](Images/08-case-2265-similar-cases.png)

![Case 2265 alert artifact](Images/09-case-2265-alert-details.png)

**Interpretation:** Defender surfaced cases with shared alerts/entities that can help analysts identify recurring patterns. Similar cases are not necessarily merged into one incident. This evidence demonstrates similarity-based case context, not proven cross-product correlation across endpoint, identity, email, and cloud workloads.

## 3.4 User and Device Investigation

Case 2264 was reviewed because its attack graph connected a source IP, device, and user entity.

| Entity | Observed value |
|---|---|
| Source IP | `177.104.136.183` |
| Device | `sentinel-win-vm` |
| User | `\.\Administrator` (displayed in portal as `.-Administrator` / local Administrator entity) |

![Case 2264 attack graph](Images/10-case-2264-attack-graph.png)

The Assets view showed one device and one user. Mailboxes, apps, cloud resources, and AI agents showed zero assets in this case view. The device panel explicitly stated that the device was not listed in inventory and only partial device information was available.

![Case 2264 device asset details](Images/11-case-2264-device-asset-details.png)

The Users tab displayed one user, `.-Administrator`, with **No data available** for user status; a domain value was not shown.

![Case 2264 user assets](Images/12-case-2264-user-assets.png)

**Result:** The user/device entities and their relationship in the case graph were observed. The user status/domain and full device inventory information were unavailable. No account compromise or full endpoint compromise is inferred from the asset view alone.

## 3.5 Sentinel and Defender Integration

The Microsoft Defender XDR data connector was selected in the Sentinel workspace `sentinellab-law`. The connector list showed **17 connectors** in total and **11 connected**; Microsoft Defender XDR was marked **Connected**.

![Sentinel connector list with Defender XDR connected](Images/13-sentinel-defender-xdr-connector-list.png)

The connector page listed prerequisites including Sentinel workspace read/write permissions, appropriate tenant permissions, and an eligible Microsoft Defender XDR licence. It listed event tables/data types such as `SecurityIncident`, `SecurityAlert`, and Defender product event tables.

![Defender XDR connector prerequisites and data types](Images/14-defender-xdr-connector-prerequisites.png)

The connector configuration summary displayed these product-level connection counters:

| Product/data source | Displayed connection counter |
|---|---:|
| Microsoft Defender for Endpoint | 5/10 connected |
| Microsoft Defender for Office 365 | 0/5 connected |
| Microsoft Defender for Cloud Apps | 0/1 connected |
| Microsoft Defender for Identity | 0/3 connected |
| Microsoft Defender Alerts | 1/2 connected |

The same panel showed `0` for the displayed data-received metrics and `--` for Last Log Received. The screenshot's visible graph/summary is therefore not evidence of recent data ingestion. The `Connect incidents & alerts` configuration was not located/verified during this exercise; it is recorded as **not verified**, not enabled.

![Defender XDR product connection counters and data received metrics](Images/15-defender-xdr-event-connection-status.png)

### Integration conclusion

- Microsoft Defender XDR connector status: **Connected** (portal-confirmed).
- Product-level event connections: partial, as shown by the counters above.
- Displayed data-received metrics: **0**.
- Last log received: `--`.
- `Connect incidents & alerts` setting: **Not visible / not verified**.
- Live Defender telemetry ingestion into Sentinel: **Not verified**.

Do not claim that connector connectivity proves successful event ingestion or that incidents and alerts are being shared. No connector settings were changed during this verification.

---

# Overall Phase 06 Status

| Part | Work | Status | Evidence-based note |
|---|---|---|---|
| Part 1 | Microsoft Defender for Endpoint | Completed with limitations | Portal reviewed; MDE onboarding, full inventory, device timeline, and native Advanced Hunting not established |
| Part 2 | Endpoint Investigation | Completed with limitations | Event ID 4688 process review completed; 4663/4656 file-access events unavailable |
| Part 3 | Microsoft Defender XDR | Completed with limitations | Cases, similar cases, entities, and connector status reviewed; live XDR ingestion not verified |

## Key skills practised

- Windows Security Event ID 4688 process investigation using KQL.
- Reviewing parent process, process path, account, and command-line context.
- Checking Authenticode signature status for a Windows executable.
- Recognizing the difference between process creation and file-access auditing.
- Reviewing Defender cases, alerts, similar cases, and shared entities.
- Investigating user and device assets with incomplete inventory data.
- Verifying Sentinel connector status and interpreting product-level connection counters.
- Recording telemetry/licensing limitations without overstating results.

## Limitations and items not claimed

1. The Windows VM was not confirmed as onboarded to Microsoft Defender for Endpoint.
2. The Event ID 4688 work was Sentinel-based hunting, not native Defender Advanced Hunting.
3. No Event ID 4663 or 4656 file-access events were returned in the checked 30-day period.
4. Full device inventory and a native MDE device timeline were unavailable.
5. Similar cases were observed, but multi-alert or cross-product XDR correlation was not demonstrated.
6. The Defender XDR connector showed Connected, but displayed data-received metrics were zero and Last Log Received was `--`.
7. The `Connect incidents & alerts` setting was not visible/verified.
8. No Defender licence/trial was purchased or activated as part of this work.

## Security and cost notes

- Review and redact tenant identifiers, subscription IDs, email addresses, and public IPs before publishing screenshots publicly. The source IP shown in the case evidence is retained here only as part of the lab investigation record; consider masking it in a public GitHub copy.
- Deallocate the Azure VM when it is not being used. Deallocation generally stops VM compute charges, but disks and other retained resources may continue to incur charges.
- Review Sentinel ingestion and Azure Cost Management regularly. Avoid enabling additional paid Defender plans or trials solely to complete this portfolio phase.

## Evidence index

All screenshots are stored in `Images/` and embedded beside the corresponding investigation step above.

| Screenshot | Evidence description |
|---|---|
| `01-process-investigation-event-4688-last-7-days.png` | Event ID 4688 process creation query and returned Windows process rows |
| `02-process-investigation-follow-up-query-1.png` | Follow-up process investigation query/results |
| `03-process-investigation-follow-up-query-2.png` | Additional process investigation query/results |
| `04-powershell-executable-signature-validation.png` | PowerShell executable Authenticode status: Valid / Signature verified |
| `05-process-investigation-command-line-results.png` | Command-line filtered Event ID 4688 results; 30 records shown |
| `06-defender-xdr-home-overview.png` | Microsoft Defender portal Home page |
| `07-defender-cases-list.png` | Defender Cases list, including Case 2265 |
| `08-case-2265-similar-cases.png` | Case 2265 Similar Cases view; 20 items and shared alert/entity counts |
| `09-case-2265-alert-details.png` | Case 2265 Alerts artifact; one alert, Medium, Resolved, Credential Access |
| `10-case-2264-attack-graph.png` | Case 2264 attack graph connecting IP, device, and user |
| `11-case-2264-device-asset-details.png` | Device asset panel and not-in-inventory warning |
| `12-case-2264-user-assets.png` | User asset row and unavailable status/domain details |
| `13-sentinel-defender-xdr-connector-list.png` | Sentinel connector list; Defender XDR marked Connected |
| `14-defender-xdr-connector-prerequisites.png` | Connector prerequisites and listed data types |
| `15-defender-xdr-event-connection-status.png` | Product connection counters and zero data-received metrics |

---

**Phase 06 documentation status: Complete.** Practical work is recorded with explicit evidence and limitations. This phase is ready to be placed into the existing `Microsoft-Sentinel-SOC-Project/` repository as a single phase folder.
