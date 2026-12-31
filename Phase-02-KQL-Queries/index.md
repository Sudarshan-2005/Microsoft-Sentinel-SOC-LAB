---
layout: default
title: Phase 02 — KQL Fundamentals
---

# Phase 02 — KQL Fundamentals 🔎📊

This phase demonstrates practical Kusto Query Language (KQL) skills using Windows Security Events in Microsoft Sentinel and Azure Log Analytics.

## Focus Areas

- Querying the `SecurityEvent` table
- Filtering successful and failed logon events
- Selecting fields with `project` and sorting results
- Aggregating Event IDs and accounts with `summarize` and `count()`
- Finding unique values with `distinct`
- Creating readable categories with `extend` and `case()`
- Time filtering with `ago()`, `now()`, and `between`
- Filtering strings with `contains` and `startswith`
- Combining datasets with `let` and `join`
- Extracting values with `parse`
- Visualizing results with `render barchart` and `render timechart`

## Evidence

This phase includes 18 practical screenshots and a reusable KQL query collection.

## Files

- **[Complete Phase 02 documentation](README.md)** — step-by-step explanations, query purpose, SOC use, operator reference, and validation.
- **[KQL query collection](queries.kql)** — queries demonstrated in the screenshots, organized by topic.
- **[Screenshot evidence](Images/)** — practical screenshots in exercise order.

## Lab Context

- Workspace: `sentinellab-law`
- Table: `SecurityEvent`
- Endpoint: `sentinel-win-vm`

---

➡️ **[Return to the project index](../)**
