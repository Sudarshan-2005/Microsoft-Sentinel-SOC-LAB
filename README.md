# Microsoft Sentinel SOC Hands-On Project

This portfolio documents a hands-on Microsoft Sentinel SOC learning lab using Microsoft Azure, Windows Security Events, Kusto Query Language (KQL), threat hunting, detection engineering, incident response, Microsoft Defender portal investigation, and SOC automation.

## Project phases

### Phase 01 — Azure Lab Setup
- Azure resource group and Log Analytics workspace
- Microsoft Sentinel deployment
- Windows Server VM, Azure Monitor Agent (AMA), and Data Collection Rule (DCR)
- Windows Security Events ingestion validation

➡️ [Open Phase 01](Phase-01-Azure-Lab-Setup/)

### Phase 02 — KQL Fundamentals
- SecurityEvent queries, filtering, projection, sorting, and aggregation
- Time and string filters, joins, parsing, and visualizations

➡️ [Open Phase 02](Phase-02-KQL-Queries/)

### Phase 03 — Sentinel Configuration and Data Connectors
- Workspace configuration, retention, watchlists, and threat-intelligence review
- AMA/DCR configuration and ingestion validation
- Defender XDR solution and connector review, with ingestion limitations documented

➡️ [Open Phase 03](Phase-03-Sentinel-Configuration-and-Data-Connectors/)

### Phase 04 — SOC Investigation and Threat Hunting
- Windows authentication and account-event investigation
- Process and PowerShell event review
- IOC and user-activity hunting with KQL

➡️ [Open Phase 04](Phase-04-SOC-Investigation-and-Threat-Hunting/)

### Phase 05 — Detection Engineering and Incident Response
- Failed-logon analytics rule and threshold validation
- Alert triage, incident investigation, and response documentation
- Additional detection scenarios and their evidence limitations

➡️ [Open Phase 05](Phase-05-Detection-Engineering-and-Incident-Response/)

### Phase 06 — Defender XDR and Endpoint Investigation
- Defender portal and connector review
- Windows SecurityEvent-based process investigation
- Explicit documentation of MDE onboarding, licensing, and telemetry limitations

➡️ [Open Phase 06](Phase-06-Defender-XDR-and-Endpoint-Investigation/)

### Phase 07 — SOC Automation and Workbooks
- Sentinel automation rules and incident actions
- Logic Apps playbook and email notification test
- Workbooks, incident summaries, and failed-login trends
- Publication and dynamic-filtering limitations documented

➡️ [Open Phase 07](Phase-07-SOC-Automation-and-Workbooks/)

## Roadmap status

- **Phases 01–07:** Completed as documented in their individual folders.
- **Phase 08 — Cloud Security:** Postponed; it is not included in this portfolio package.
- **Phase 09 — Final project review and GitHub publishing:** This is the consolidation/review stage, not a new lab phase. No separate Phase 09 folder is required.

## Repository navigation

- `README.md` — project overview and phase navigation
- `index.md` — web-friendly landing page
- Each phase folder contains its phase documentation, `index.md`, relevant KQL files, and `Images/` evidence where applicable.

## Evidence and limitations

Screenshots show the state at the time they were captured; they do not prove that cloud resources or integrations remain active. Review each phase's limitations before interpreting configuration as operational. In particular, Phase 06 does not claim that a device was onboarded to Microsoft Defender for Endpoint, and Phase 07 distinguishes a successful playbook test from verified publication/live operation.

## Security and publication disclaimer

This is a controlled learning-lab portfolio, not a production security assessment. Before making the repository public, inspect every screenshot and text file and redact personal account names, email addresses, tenant/subscription/resource identifiers, public IP addresses where they identify the user or lab, and any other sensitive data. Never publish passwords, tokens, private keys, connection strings, or secrets.
