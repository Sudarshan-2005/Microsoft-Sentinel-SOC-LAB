---
layout: default
title: Phase 03 — Sentinel Configuration & Data Connectors
---

# Phase 03 — Microsoft Sentinel Configuration & Data Connectors 🛡️

This phase contains **three practical parts** with step-by-step explanations, KQL, observed results, and screenshot evidence.

## Part 1 — Microsoft Sentinel Configuration

1.1 Verify the Microsoft Sentinel workspace  
1.2 Review workspace data retention  
1.3 Create the SOC threat-IP watchlist  
1.4 Validate the watchlist with KQL  
1.5 Create a training threat-intelligence indicator  
1.6 Verify indicator visibility  
1.7 Query the `ThreatIntelIndicators` table  
1.8 Review `SecurityEvent` table retention

**Result:** Completed. The watchlist returned three records, the training indicator was queried successfully, and retention settings were reviewed.

## Part 2 — Connecting the Windows Machine

2.1 Verify Windows Security Events via AMA  
2.2 Review the existing Data Collection Rule  
2.3 Validate Windows SecurityEvent ingestion with KQL

**Result:** Completed and validated. The existing AMA connector and DCR were reused; KQL returned 154 events for `sentinel-win-vm` in the observed 24-hour window.

## Part 3 — Microsoft Defender XDR Integration

3.1 Install the Microsoft Defender XDR solution  
3.2 Verify the Microsoft Defender XDR connector  
3.3 Review incidents, entities, and event-source configuration  
3.4 Validate `SecurityAlert` and `SecurityIncident` tables

**Result:** Solution installed and connector displayed Connected. Individual Defender event-source counters showed zero connected, incident/alert configuration was disabled due to Unified Security Operations Platform onboarding, and no alert/incident records were returned. **Live Defender event ingestion remains unverified.**

## Files

- **[Complete Phase 03 documentation](README.md)** — full walkthrough, configuration details, KQL, observed results, limitations, and embedded screenshots.
- **[Validation query collection](validation-queries.kql)** — reusable queries from all three parts.
- **[Screenshot evidence](Images/)** — screenshots in exercise order.

## Lab context

- Workspace: `sentinellab-law`
- Windows endpoint: `sentinel-win-vm`
- Windows event table: `SecurityEvent`
- AMA: existing installation from Phase 01
- DCR: existing rule shown as `multiplefaild`

➡️ **[Return to the project index](../)**
