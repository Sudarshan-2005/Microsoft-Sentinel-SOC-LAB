---
layout: default
title: Phase 06 — Defender XDR and Endpoint Investigation
---

# Phase 06 — Microsoft Defender for Endpoint, Endpoint Investigation & Defender XDR 🛡️

This phase covers Defender portal fundamentals, Sentinel-based Windows process investigation, file-investigation visibility, Defender XDR case review, user/device assets, and Sentinel connector verification.

## Parts

1. **Microsoft Defender for Endpoint** — portal overview, onboarding/inventory concepts, alert visibility, device timeline limitations, and distinction between native Defender Advanced Hunting and Sentinel KQL.
2. **Endpoint Investigation** — process investigation using Windows Security Event ID 4688 and file investigation using Event IDs 4663/4656, with the unavailable file-audit telemetry documented.
3. **Microsoft Defender XDR** — XDR overview, incidents and alerts, similar-case correlation, user/device investigation, and Sentinel–Defender connector verification.

## Files

- [Complete Phase 06 documentation](README.md)
- [Screenshot evidence](Images/)

## Lab Context

- Sentinel workspace: `sentinellab-law`
- Windows VM: `sentinel-win-vm`
- Main log table: `SecurityEvent`
- Main process event: `4688`

## Evidence note

The work is completed with limitations. MDE onboarding and live Defender XDR event ingestion were not verified. Sentinel-collected Windows Security Events are not described as native Defender for Endpoint telemetry.

➡️ [Return to the project index](../)
