---
layout: default
title: Phase 04 — SOC Investigation and Threat Hunting
---

# Phase 04 — SOC Investigation and Threat Hunting

This phase contains three practical parts and 15 roadmap steps. It includes a one-page summary for the entire phase, evidence-matched KQL, investigation decisions and responses, and clearly stated evidence limitations.

## Parts
- **Part 1 — Windows Investigation (Steps 1–5):** failed/successful logons, lockouts, IP/account correlation, focused user timeline and additional account lifecycle event review.
- **Part 2 — Process Investigation (Steps 6–10):** Event ID 4688, parent-child process review, PowerShell investigation, command-line auditing and process timelines.
- **Part 3 — Threat Hunting (Steps 11–15):** IOC, IP and user hunting, MITRE ATT&CK mapping and investigation timeline creation.

## Key evidence notes
- Step 1 screenshot shows 13 failed-logon rows.
- Steps 4 and 5 now include their matching correlation screenshots.
- Account events 4720, 4724, 4728 and 4738 have screenshots; 4722 is explicitly marked query-only/not visually verified.
- Events 4723 and 4726 retain the no-records-returned result.
- T1566 and T1046 are not listed as observed.

➡️ [Open the full step-by-step documentation](README.md)

## Supporting files
- [KQL query collection](queries.kql)
- `Images/Part-1-Windows-Investigation/`
- `Images/Part-2-Process-Investigation/`
- `Images/Part-3-Threat-Hunting/`
