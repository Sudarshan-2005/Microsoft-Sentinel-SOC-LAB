---
title: Phase 03 — Microsoft Sentinel Configuration
---

# Phase 03 — Microsoft Sentinel Configuration & Data Connectors

**Platform:** Microsoft Azure / Microsoft Sentinel  
**Workspace:** `sentinellab-law`  
**Windows endpoint:** `sentinel-win-vm`  
**Focus:** Sentinel configuration, watchlists, threat intelligence, retention, Windows Security Events through AMA/DCR, and Microsoft Defender XDR integration review.

## Phase objective

This phase builds on the Azure lab from Phase 01 and KQL skills from Phase 02. It contains three practical parts:

1. **Part 1 — Microsoft Sentinel Configuration:** workspace review, retention, watchlist, threat-intelligence indicator, and table-retention validation.
2. **Part 2 — Connecting the Windows Machine:** verify the existing Windows Security Events via AMA connector and DCR, then validate incoming events with KQL.
3. **Part 3 — Microsoft Defender XDR Integration:** install the solution, inspect connector configuration, and test whether alert/incident records are available.

> **Evidence-based status:** Parts 1 and 2 were completed and validated. In Part 3, solution installation and connector status were confirmed, but Defender event ingestion was not verified. The connector displayed **Connected**, while individual event connection counters showed zero connected and no `SecurityAlert` or `SecurityIncident` records were returned. This limitation is recorded accurately; this phase does not claim successful live Defender ingestion.

## Lab environment

| Component | Observed value |
|---|---|
| SIEM | Microsoft Sentinel |
| Log Analytics workspace | `sentinellab-law` |
| Windows VM | `sentinel-win-vm` |
| Windows event table | `SecurityEvent` |
| Agent | Azure Monitor Agent (AMA) |
| Existing DCR | `multiplefaild` |
| DCR filter | `AllEvents` |
| Watchlist alias | `SOC_Threat_IPs` |
| Training indicator | `203.0.113.7` |

## Phase contents

- [Part 1 — Microsoft Sentinel Configuration](#part-1--microsoft-sentinel-configuration)
- [Part 2 — Connecting the Windows Machine](#part-2--connecting-the-windows-machine)
- [Part 3 — Microsoft Defender XDR Integration](#part-3--microsoft-defender-xdr-integration)
- [Validation query collection](validation-queries.kql)
- [Evidence index](#evidence-index)
- [Final phase result](#final-phase-result)

---

# Part 1 — Microsoft Sentinel Configuration

## 1.1 Verify the Microsoft Sentinel workspace

**Purpose:** Confirm that the intended Log Analytics workspace is selected and Microsoft Sentinel is available.

**What was checked:** Workspace `sentinellab-law` was selected and Sentinel was accessible from the Azure portal. A zero-event overview at a particular moment is not, by itself, proof that Sentinel is misconfigured.

**Result:** Workspace access and Sentinel deployment were verified.

> The available evidence set did not contain a dedicated overview screenshot for this individual step; the workspace is identified throughout the remaining evidence.

## 1.2 Review workspace data retention

**Purpose:** Understand how long workspace data is retained and avoid unnecessary retention-cost changes.

**Observed:** Workspace pricing tier was Pay-as-you-go and workspace retention was shown as **60 days**. The existing setting was reviewed; no retention increase was made. Retention beyond the included interactive period may have additional cost implications, so check current Azure pricing before changing settings.

**Result:** Existing 60-day retention was reviewed.

> A separate workspace-retention screenshot was not present in the supplied Phase 03 evidence folder. The table-retention screenshot is included in step 1.8.

## 1.3 Create the SOC threat-IP watchlist

**Purpose:** Store example IP indicators so analysts can reference them in KQL investigations.

| Setting | Value |
|---|---|
| Name / alias | `SOC_Threat_IPs` |
| Description | Practice watchlist containing suspicious IPs for SOC investigation and KQL queries |
| Source | Local CSV file |
| Search key | `IPAddress` |
| CSV columns | `IPAddress`, `Description` |

The CSV contained these documentation-only example addresses:

| IP address | Description |
|---|---|
| `192.0.2.10` | Documentation example IP |
| `198.51.100.25` | Documentation example IP |
| `203.0.113.7` | Documentation example IP |

These addresses belong to reserved documentation ranges. They are not real malicious infrastructure.

**Result:** Watchlist creation and CSV import were completed.

![SOC threat-IP watchlist configuration](Images/03-watchlist-configuration.png)

## 1.4 Validate the watchlist with KQL

```kql
_GetWatchlist('SOC_Threat_IPs')
| take 10
```

`_GetWatchlist()` retrieves the watchlist by its alias; `take 10` displays up to ten records. The query returned the three imported example rows.

**SOC use:** An analyst can compare observed IP addresses against a maintained set of values during an investigation.

**Result:** Three watchlist records were returned successfully.

![Watchlist KQL validation](Images/04-watchlist-validation.png)

## 1.5 Create a training threat-intelligence indicator

**Purpose:** Practice creating an indicator and making it available in Sentinel's threat-intelligence experience.

| Field | Value |
|---|---|
| Indicator value | `203.0.113.7` |
| Name | `SOC_Lab_Test_IP` |
| Observable type | IPv4 address |
| Description | `Training IOC for Microsoft Sentinel lab` |
| Source | `SOC Training Lab` |

`203.0.113.7` is a reserved TEST-NET documentation address and was used only for training.

**Result:** The training indicator was created and appeared in the Threat Intelligence interface.

![Training threat-intelligence indicator](Images/05-threat-intelligence-indicator.png)

## 1.6 Verify indicator visibility and 1.7 query the indicator table

```kql
ThreatIntelIndicators
| where ObservableValue == "203.0.113.7"
| project TimeGenerated, ObservableKey, ObservableValue, Pattern, SourceSystem
```

The returned record showed:

- `ObservableKey`: `ipv4-addr:value`
- `ObservableValue`: `203.0.113.7`
- `Pattern`: `[ipv4-addr:value = '203.0.113.7']`
- `SourceSystem`: `Microsoft Sentinel`

**Result:** One matching indicator record was returned. This proves that the training indicator exists in the threat-intelligence table; it does not prove that the address appeared in endpoint or network traffic.

![Threat-intelligence KQL result](Images/06-threat-intelligence-query.png)

## 1.8 Review SecurityEvent table retention

| Setting | Value |
|---|---|
| Table | `SecurityEvent` |
| Plan | Analytics |
| Interactive retention | Workspace default (60 days) |
| Total retention | 60 days |

**Result:** The table inherited the workspace's 60-day default. No separate custom table retention was configured in this review.

![SecurityEvent table retention](Images/07-securityevent-retention.png)

### Part 1 completion

**Completed.** Workspace configuration and retention were reviewed; the watchlist was created and queried; the training threat-intelligence indicator was created, located, and queried; and SecurityEvent retention was checked.

---

# Part 2 — Connecting the Windows Machine

> AMA and a DCR had already been configured in Phase 01. This part verifies and reuses that configuration instead of creating duplicate agents or rules.

## 2.1 Verify Windows Security Events via AMA

**Navigation:** Microsoft Sentinel → `sentinellab-law` → Data connectors → **Windows Security Events via AMA**.

**Observed connector details:**
- Status: **Connected**.
- Provider: Microsoft.
- Last log received: approximately 20 hours before the screenshot was captured.
- The data-received graph showed Security Events, including a displayed value of 154 for December 4.

**Result:** The Windows Security Events via AMA connector was connected and had recently received data at the time of review.

![Windows Security Events via AMA connector](Images/08-windows-security-events-ama-connector.png)

## 2.2 Review the existing Data Collection Rule

The connector configuration displayed an existing rule:

| Field | Observed value |
|---|---|
| Rule name | `multiplefaild` |
| Created by | Sentinel |
| Filter name | `AllEvents` |

The existing DCR was reused. No duplicate DCR was created.

**Result:** Existing DCR configuration was visible in the connector page.

![AMA configuration and existing DCR](Images/09-windows-security-events-ama-configuration.png)

## 2.3 Validate Windows SecurityEvent ingestion with KQL

```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| summarize EventCount=count() by Computer
```

**Observed result:**

| Computer | EventCount |
|---|---:|
| `sentinel-win-vm` | 154 |

`SecurityEvent` selects the Windows Security Events table; `ago(24h)` limits the query to the previous 24 hours; `summarize` counts records by computer.

**SOC use:** Verify that Windows security telemetry from the lab endpoint is available in the workspace.

**Result:** The query ran successfully and returned 154 events for `sentinel-win-vm` during the observed 24-hour window.

![DCR and SecurityEvent KQL validation](Images/10-dcr-validation-kql.png)

### Part 2 completion

**Completed and validated.** The AMA connector showed Connected, the existing DCR was visible, and KQL returned 154 SecurityEvent records for the Windows VM in the selected 24-hour period.

---

# Part 3 — Microsoft Defender XDR Integration

## 3.1 Install the Microsoft Defender XDR solution

**Navigation:** Microsoft Sentinel → Content hub → search for **Microsoft Defender XDR**.

The Microsoft Defender XDR solution was selected for installation. The user subsequently confirmed that installation had completed.

**Result:** Solution installation completed (user-confirmed).

![Microsoft Defender XDR solution installation](Images/11-defender-xdr-solution-installation.png)

## 3.2 Verify the Microsoft Defender XDR connector

**Navigation:** Microsoft Sentinel → Data connectors → **Microsoft Defender XDR**.

**Observed connector details:** Status **Connected**, provider Microsoft, and Last log received displayed as `--` in the portal screenshot.

**Important:** Connected status alone does not prove that every Defender product event source is configured or that event data is being ingested.

![Microsoft Defender XDR connector list](Images/12-defender-xdr-connector-list.png)

## 3.3 Review the connector configuration

### Connect incidents & alerts

The portal stated that incident and alert configuration was disabled because the workspace was onboarded to the **Unified Security Operations Platform**. Therefore, this setting could not be enabled from the connector page during this lab review.

### Connect entities

The page described an optional Microsoft Defender for Identity / UEBA integration for synchronizing user entities from on-premises Active Directory. This was not configured as part of this phase.

### Connect events

The connector displayed these individual event connection counts:

| Defender product | Connected event sources |
|---|---:|
| Microsoft Defender for Endpoint | 0/10 |
| Microsoft Defender for Office 365 | 0/5 |
| Microsoft Defender for Cloud Apps | 0/1 |
| Microsoft Defender for Identity | 0/3 |
| Microsoft Defender Alerts | 0/2 |

These counters showed zero connected event sources at the time of review. Do not interpret the overall connector's Connected status as proof that these individual event sources were streaming data.

![Microsoft Defender XDR connector page and configuration](Images/13-defender-xdr-connector-page.png)

## 3.4 Validate Defender alert and incident tables

```kql
union isfuzzy=true withsource=TableName
    SecurityAlert,
    SecurityIncident
| where TimeGenerated > ago(7d)
| summarize TotalRecords=count() by TableName
```

**Observed result:** No results were returned for the selected seven-day window. A further query without the seven-day filter was also run with an extended Logs time range and returned the same no-results outcome.

**Interpretation:** No records were available in `SecurityAlert` or `SecurityIncident` for these validation checks. This does not, by itself, prove that the connector is broken; it means that live alert/incident ingestion could not be demonstrated from the available workspace data.

![Defender alert and incident query returned no results](Images/14-defender-alert-incident-query-no-results.png)

### Part 3 result and limitation

| Check | Result |
|---|---|
| Microsoft Defender XDR solution | Installed |
| Microsoft Defender XDR connector | Connected |
| Incidents & alerts configuration | Disabled by Unified Security Operations Platform onboarding |
| Individual Defender event sources | 0 connected in displayed counters |
| `SecurityAlert` query | No records returned |
| `SecurityIncident` query | No records returned |
| Live Defender event ingestion | **Not verified** |

**Conclusion:** The solution installation and connector status were verified. Individual Defender event sources were not connected in the displayed configuration, and the workspace returned no alert or incident records in the validation checks. This phase records the integration review as completed, but does not claim successful live Defender event ingestion.

---

# Evidence index

The `Images/` folder contains the screenshots embedded throughout this README.

| Image | Evidence |
|---|---|
| `03-watchlist-configuration.png` | `SOC_Threat_IPs` watchlist configuration |
| `04-watchlist-validation.png` | Watchlist query returning imported records |
| `05-threat-intelligence-indicator.png` | Training indicator creation / visibility |
| `06-threat-intelligence-query.png` | `ThreatIntelIndicators` query result |
| `07-securityevent-retention.png` | SecurityEvent table retention |
| `08-windows-security-events-ama-connector.png` | Windows AMA connector status |
| `09-windows-security-events-ama-configuration.png` | Existing DCR and received-data view |
| `10-dcr-validation-kql.png` | KQL result showing 154 Windows events |
| `11-defender-xdr-solution-installation.png` | Defender XDR solution installation |
| `12-defender-xdr-connector-list.png` | Defender XDR connector status |
| `13-defender-xdr-connector-page.png` | Defender XDR configuration and event-source counters |
| `14-defender-alert-incident-query-no-results.png` | Alert/incident query with no results |
| `15-windows-ama-connector-current.png` | Additional current Windows AMA connector screenshot |
| `16-windows-ama-dcr-current.png` | Additional current Windows AMA DCR screenshot |

## Scope notes

- Linux machine integration is postponed until Linux is covered in the learning plan.
- The Azure Data Sources section (including separate Azure Activity and Defender for Cloud data-source tasks) is excluded from this customized roadmap.
- The separate Azure Cloud Security and Identity Investigation phase was removed from the final roadmap.
- Do not create duplicate AMA agents or DCRs when the existing Phase 01 configuration is already working.

## Security and cost notes

- Watchlist and threat-intelligence addresses are reserved documentation examples, not live malicious indicators.
- Review screenshots and redact tenant IDs, subscription IDs, account email addresses, public IPs, and other sensitive account details before publishing the repository.
- Pay-as-you-go ingestion and retention can incur charges. Review Azure Cost Management and current pricing before enabling additional data sources or increasing retention.
- Deallocating a VM does not necessarily stop charges for attached disks, reserved IPs, reserved addresses, or other retained resources.

## Skills demonstrated

- Microsoft Sentinel workspace and retention review
- Watchlist creation and KQL validation
- Threat-intelligence indicator creation and table validation
- SecurityEvent table retention review
- Azure Monitor Agent and DCR verification
- Windows Security Event ingestion validation with KQL
- Microsoft Defender XDR solution and connector review
- Evidence-based reporting of integration limitations
