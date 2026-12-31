---
layout: default
title: Phase 02 — KQL Fundamentals
---

# Phase 02 — KQL Fundamentals 🔎📊

**Platform:** Microsoft Sentinel / Azure Log Analytics  
**Workspace:** `sentinellab-law`  
**Primary table:** `SecurityEvent`  
**Lab endpoint:** `sentinel-win-vm`  
**Focus:** Querying, filtering, transforming, correlating, parsing, aggregating, and visualizing Windows Security Events with Kusto Query Language (KQL).

---

## Objective

This phase documents the KQL practical exercises performed in the Log Analytics workspace. The goal is to move from retrieving raw Windows events to preparing useful datasets for SOC investigation and basic threat hunting.

By the end of this phase, the lab demonstrates how to:

- Retrieve records from the `SecurityEvent` table.
- Filter by Event ID, computer, account, and time.
- Select relevant fields and sort results.
- Count and group events and identify distinct accounts.
- Create readable categories with `extend` and `case()`.
- Combine event datasets with `join`.
- Extract structured fields from text with `parse`.
- Visualize event counts with a bar chart and time series.

## Lab Environment

| Component | Observed value |
|---|---|
| Cloud platform | Microsoft Azure |
| SIEM | Microsoft Sentinel |
| Log workspace | `sentinellab-law` |
| KQL table | `SecurityEvent` |
| Endpoint | `sentinel-win-vm` |
| Data source | Windows Security Events |
| Query interface | Sentinel / Log Analytics Logs blade |

**Important:** Results shown in screenshots depend on the selected time range and the events generated in the lab. A query returning zero rows does not automatically mean the query syntax is wrong; first check the time range, table, endpoint name, and whether the relevant event was generated and collected.

---

# Part 1 — KQL Fundamentals and Table Exploration

## 1.1 Query the SecurityEvent Table

```kusto
SecurityEvent
| take 10
```

**What it does:** Starts with the `SecurityEvent` table and returns up to 10 records. `take` is useful when first exploring an unfamiliar table because it limits the amount of data returned.

**SOC use:** Quickly inspect the fields and event types available before writing a more specific investigation query.

![SecurityEvent basic query](Images/01-securityevent-basic-table-query.png)

## 1.2 Filter for Successful Logon Events — Event ID 4624

```kusto
SecurityEvent
| where EventID == 4624
| take 10
```

**What it does:** `where` keeps only records whose `EventID` equals `4624`. Windows Security Event ID 4624 represents a successful logon.

**SOC use:** Review successful authentication activity. An analyst should then inspect the account, logon type, source address (when populated), computer, and time. A successful logon is not automatically malicious; it must be assessed in context.

![Event ID 4624 filter](Images/02-filter-eventid-4624-query.png)

## 1.3 Select Relevant Columns with `project`

```kusto
SecurityEvent
| where EventID == 4624
| project TimeGenerated, EventID, Account, LogonType, IpAddress, Computer
```

**What it does:** `project` controls which columns appear in the output. It does not change the underlying event; it makes the result easier to read by showing selected fields.

**Field purpose:**

| Field | Investigation meaning |
|---|---|
| `TimeGenerated` | Time the event was recorded in the workspace |
| `EventID` | Windows event identifier |
| `Account` | Account associated with the event |
| `LogonType` | Type of logon recorded |
| `IpAddress` | Source address when supplied by the event |
| `Computer` | Endpoint that generated the event |

**SOC use:** Reduce visual noise and focus on fields relevant to authentication triage.

![Project fields](Images/03-project-investigation-fields.png)

---

# Part 2 — Aggregation and Account Analysis

## 2.1 Count Events by Event ID

```kusto
SecurityEvent
| summarize EventCount = count() by EventID
| sort by EventCount desc
```

**What it does:** `summarize` groups records by `EventID`; `count()` counts the records in each group; `sort by EventCount desc` places the largest count first.

**SOC use:** Understand which Windows event types are most common in the selected period. This helps an analyst understand normal lab activity and identify event types that may need closer review. High volume alone is not proof of an attack.

![Event ID count](Images/04-summarize-eventid-count.png)

## 2.2 Count Events by Account

```kusto
SecurityEvent
| summarize EventCount = count() by Account
| sort by EventCount desc
| take 10
```

**What it does:** Groups events by the `Account` field, counts events for each account, sorts from highest to lowest, and displays the top 10 rows.

**SOC use:** Identify accounts generating a large volume of events. Validate whether the account is a user, service, machine, or built-in account before deciding whether activity is suspicious.

![Account count](Images/05-summarize-account-count.png)

## 2.3 Find Unique Account Values with `distinct`

```kusto
SecurityEvent
| distinct Account
```

**What it does:** Returns unique values from the `Account` column rather than repeating the same account for every event.

**SOC use:** Build a quick list of accounts present in the event data. This can help identify expected service or machine accounts and spot unfamiliar account names for further review.

![Distinct accounts](Images/06-distinct-account-values.png)

---

# Part 3 — Transforming and Filtering Data

## 3.1 Create a Readable Logon Category with `extend` and `case()`

```kusto
SecurityEvent
| where EventID == 4624
| extend LogonCategory = case(
    LogonType == 2, "Interactive",
    LogonType == 3, "Network",
    LogonType == 5, "Service",
    LogonType == 10, "Remote Interactive",
    "Other"
)
| project TimeGenerated, Account, LogonType, LogonCategory, Computer
```

**What it does:** `extend` adds a calculated column called `LogonCategory`. `case()` checks each condition in order and returns the matching label. If none match, it returns `Other`.

**Logon types shown in this exercise:**

| Logon type | Label used in this query |
|---:|---|
| 2 | Interactive |
| 3 | Network |
| 5 | Service |
| 10 | Remote Interactive |
| Other | Any value not matched above |

**SOC use:** Convert numeric logon types into readable labels to make authentication-event review easier. The mapping is a simplified interpretation for this exercise; check the event details and Windows documentation during a real investigation.

![Extend and case](Images/07-extend-case-logon-category.png)

## 3.2 Filter the Last 24 Hours with `ago()`

```kusto
SecurityEvent
| where TimeGenerated >= ago(24h)
| project TimeGenerated, EventID, Account, Computer
| sort by TimeGenerated desc
```

**What it does:** `ago(24h)` represents the time 24 hours before the query runs. The filter keeps records generated at or after that point. `sort` displays the newest events first.

**SOC use:** Focus an investigation on recent activity instead of searching an unnecessarily broad time period.

![Ago 24 hours](Images/08-time-filter-ago-24h.png)

## 3.3 Filter by Endpoint and Event ID

```kusto
SecurityEvent
| where EventID == 4624
| where Computer == "sentinel-win-vm"
| project TimeGenerated, Account, LogonType, IpAddress, Computer
| sort by TimeGenerated desc
```

**What it does:** Applies two filters: only successful logons (Event ID 4624) and only records from the lab endpoint. It then selects useful fields and sorts newest first.

**SOC use:** Scope an investigation to one endpoint to avoid mixing events from other machines.

![Endpoint and Event ID filter](Images/09-filter-computer-and-eventid-4624.png)

## 3.4 Match Multiple Event IDs with `in`

```kusto
SecurityEvent
| where EventID in (4624, 4625)
| project TimeGenerated, EventID, Account, LogonType, IpAddress, Computer
| sort by TimeGenerated desc
```

**What it does:** `in` matches a value against a list. This query returns records with Event ID 4624 (successful logon) or 4625 (failed logon).

**SOC use:** Review successful and failed authentication events together to build a broader picture of logon activity. Compare timestamps, account names, source addresses, and logon types.

![Event ID in list](Images/10-filter-eventid-in-list.png)

## 3.5 Filter a Time Window with `between`, `ago()`, and `now()`

```kusto
SecurityEvent
| where TimeGenerated between (ago(24h) .. now())
| project TimeGenerated, EventID, Account, Computer
| take 10
```

**What it does:** `between (start .. end)` keeps events inside the specified time interval. `ago(24h)` sets the start to 24 hours ago, and `now()` sets the end to the current query time.

**SOC use:** Define a clear investigation window. This is especially useful when reviewing activity before and after a reported security event.

![Time range between](Images/11-time-filter-between-ago-now.png)

## 3.6 Exclude Event IDs with `!in`

```kusto
SecurityEvent
| where EventID !in (4624, 4625)
| project TimeGenerated, EventID, Account, Computer
| take 10
```

**What it does:** `!in` excludes records whose `EventID` is in the supplied list. Here, both successful and failed logon events are excluded.

**SOC use:** Remove common authentication events from a result set when the investigation is focused on other Windows event types. Use carefully: excluding event types can hide evidence relevant to an investigation.

![Exclude Event IDs](Images/12-exclude-eventids-not-in.png)

## 3.7 Search Text with `contains`

```kusto
SecurityEvent
| where Account contains "SYSTEM"
| project TimeGenerated, EventID, Account, Computer
| take 10
```

**What it does:** `contains` filters for values where the `Account` text includes the string `SYSTEM`.

**SOC use:** Search for account names containing a known string. This can be useful for quick discovery, but it may return more than one account and should not be treated as an exact match.

![Contains SYSTEM](Images/13-string-filter-contains-system.png)

## 3.8 Search a Prefix with `startswith`

```kusto
SecurityEvent
| where Account startswith "WORKGROUP"
| project TimeGenerated, EventID, Account, Computer
| take 10
```

**What it does:** `startswith` returns records where the `Account` value begins with the specified text.

**SOC use:** Narrow results to account names following a known naming pattern. Confirm the complete account identity before drawing conclusions.

![Startswith WORKGROUP](Images/14-string-filter-startswith-workgroup.png)

---

# Part 4 — Combining and Parsing Data

## 4.1 Define Reusable Datasets with `let` and Combine Them with `join`

The screenshot exercise defines two datasets: successful logon events (4624) and process-creation events (4688). It then joins the datasets using the `Computer` field.

```kusto
let LogonEvents = SecurityEvent
| where EventID == 4624
| project Computer, Account, LogonTime = TimeGenerated;
let ProcessEvents = SecurityEvent
| where EventID == 4688
| project Computer, ProcessTime = TimeGenerated;
LogonEvents
| join kind=inner ProcessEvents on Computer
| take 10
```

**What it does:**

- `let` creates a named query variable that can be reused later in the same query.
- `LogonEvents` contains successful logon records.
- `ProcessEvents` contains process-creation records.
- `project` selects the join key and renames `TimeGenerated` to meaningful time columns.
- `join kind=inner` returns rows where the join key exists in both datasets.
- `on Computer` uses the computer name as the matching key.

**Important interpretation:** This exact exercise joins records by computer name only. It can produce multiple combinations of logon and process events from the same computer; it does not prove that a particular process was launched by a particular logon session. A production investigation should use stronger correlation fields where available (for example, account, process identifiers, logon identifiers, and a reasonable time relationship).

**SOC use:** Learn how to correlate two event datasets and prepare a combined view for deeper investigation.

![Join logon and process events](Images/15-join-logon-and-process-events.png)

## 4.2 Extract Fields from Text with `parse`

```kusto
print RawText = "User=sentinellab;IP=10.0.0.5;Action=Login"
| parse RawText with "User=" User ";IP=" IP ";Action=" Action
| project RawText, User, IP, Action
```

**What it does:** `print` creates a sample text value. `parse` extracts values from the text using the fixed labels and separators. `project` displays the original text and the extracted fields.

**Expected extracted values in the sample:**

| Output column | Sample value |
|---|---|
| `User` | `sentinellab` |
| `IP` | `10.0.0.5` |
| `Action` | `Login` |

**SOC use:** Extract useful fields from semi-structured text when data arrives in a predictable format. In real logs, validate the format and handle missing or inconsistent delimiters.

![Parse raw text](Images/16-parse-rawtext-fields.png)

---

# Part 5 — Visualizing Security Events

## 5.1 Visualize Event Counts with `render barchart`

```kusto
SecurityEvent
| summarize EventCount = count() by EventID
| sort by EventCount desc
| render barchart
```

**What it does:** The query first counts records per Event ID, sorts the counts, and then renders the results as a bar chart.

**SOC use:** Compare the volume of different event types visually and identify which event IDs dominate the selected period. A high count should be investigated in context, not assumed to be malicious.

![Event ID bar chart](Images/17-render-eventid-barchart.png)

## 5.2 Build a Time Series with `make-series` and `render timechart`

```kusto
SecurityEvent
| make-series EventCount = count() default=0
    on TimeGenerated
    from ago(24h) to now()
    step 1h
| render timechart
```

**What it does:** `make-series` creates time-based buckets at one-hour intervals and counts events in each bucket. `default=0` fills empty intervals with zero. `render timechart` displays the resulting series as a time chart.

**SOC use:** Observe changes in event volume over time. Spikes may warrant investigation, but they must be correlated with event types, users, endpoints, and known administrative activity.

![Event time chart](Images/18-make-series-timechart.png)

---

# Part 6 — KQL Operator Reference

| Operator / function | Meaning | Typical SOC purpose |
|---|---|---|
| `where` | Filters rows using a condition | Narrow events to a user, endpoint, Event ID, or time window |
| `take` | Returns a limited number of rows | Preview data and test a query |
| `project` | Selects or renames columns | Show investigation-relevant fields |
| `sort by` | Orders rows | Review newest events or highest counts first |
| `summarize` | Aggregates rows | Count events by Event ID or account |
| `count()` | Counts rows in a group | Measure event volume |
| `distinct` | Returns unique values | Identify unique accounts or endpoints |
| `extend` | Adds a calculated column | Create readable or derived fields |
| `case()` | Evaluates conditions and returns a value | Convert numeric values into labels |
| `ago()` | Calculates a time relative to now | Search recent activity |
| `now()` | Current query time | Set the end of a time window |
| `between` | Filters values within a range | Define an investigation time interval |
| `in` | Matches any value in a list | Search multiple Event IDs |
| `!in` | Excludes values in a list | Exclude selected Event IDs |
| `contains` | Matches text appearing within a value | Search account or text fields |
| `startswith` | Matches a value beginning with text | Search naming prefixes |
| `let` | Defines a reusable query variable | Build readable multi-stage queries |
| `join` | Combines tables/datasets using matching keys | Correlate related event data |
| `parse` | Extracts fields from a string pattern | Turn structured text into columns |
| `make-series` | Builds values across time or another axis | Prepare time-based trend data |
| `render barchart` | Displays query output as a bar chart | Compare event counts |
| `render timechart` | Displays query output as a time chart | Review event volume over time |

## KQL Query Reading Pattern

A useful way to read a KQL query is from top to bottom:

1. **Table:** Which data source is being queried?
2. **Filter:** Which records should remain?
3. **Transform:** Are new columns or labels being created?
4. **Select:** Which fields are important to display?
5. **Aggregate / correlate:** Do records need to be counted or joined?
6. **Order / limit:** Should the output be sorted or restricted?
7. **Visualize:** Should the result be displayed as a chart?

KQL uses the pipe character (`|`) to pass the output of one operator to the next.

---

# Part 7 — SOC Analyst Application

The exercises in this phase build a foundation for common SOC L1 activities:

| SOC task | KQL skills used |
|---|---|
| Review recent endpoint activity | Table query, `take`, `sort`, time filters |
| Investigate successful logons | Event ID 4624, `where`, `project` |
| Review failed logons | Event ID 4625, `where`, `project`, time filters |
| Compare successful and failed logons | `in (4624, 4625)` |
| Identify frequent event types | `summarize`, `count()`, `sort` |
| Identify accounts in the dataset | `distinct`, `summarize by Account` |
| Make logon records easier to read | `extend`, `case()` |
| Correlate logon and process activity | `let`, `join` |
| Extract fields from raw text | `parse` |
| Understand event volume and trends | `render barchart`, `make-series`, `render timechart` |

## Example — Focused Failed Logon Review

The screenshots include a query for both Event IDs 4624 and 4625. For a focused failed-logon review, use:

```kusto
SecurityEvent
| where EventID == 4625
| where TimeGenerated >= ago(24h)
| project TimeGenerated, Account, IpAddress, LogonType, Computer
| sort by TimeGenerated desc
```

**L1 review points:**

- Which account experienced the failed logon?
- Which endpoint generated the event?
- What is the event time, and are there repeated attempts?
- Is a source IP address populated? If so, is it expected for that environment?
- What logon type is recorded?
- Are there related successful logons (Event ID 4624) before or after the failures?
- Is the activity expected, suspicious, or inconclusive based on the available evidence?

Do not classify an event as an attack based on one field alone. Correlate the available evidence and follow the organization's escalation procedure.

---

# Validation Checklist

- [x] Queried the `SecurityEvent` table.
- [x] Filtered Event ID 4624.
- [x] Selected columns using `project`.
- [x] Counted events by Event ID and account.
- [x] Listed unique account values using `distinct`.
- [x] Created a logon category using `extend` and `case()`.
- [x] Applied relative and explicit time filters.
- [x] Filtered and excluded multiple Event IDs using `in` and `!in`.
- [x] Applied `contains` and `startswith` string filters.
- [x] Defined datasets with `let` and combined them with `join`.
- [x] Extracted fields using `parse`.
- [x] Rendered a bar chart and a time chart.

## Skills Demonstrated

- Kusto Query Language fundamentals
- Windows Security Event analysis
- Authentication event filtering
- Account and Event ID aggregation
- Time-based log investigation
- KQL data transformation and parsing
- Basic event correlation using joins
- Security-event visualization

## Evidence

The `Images/` folder contains the 18 screenshots supplied for this phase. Each screenshot is embedded in the relevant section above. The executable query collection is also provided in `queries.kql`.

---

## Disclaimer

All activities were performed in a controlled learning lab using the available Azure workspace data. Screenshots and query outputs reflect the selected time range and lab state at capture time. Review and redact account identifiers, tenant details, IP addresses, and other sensitive information before publishing this repository publicly.
