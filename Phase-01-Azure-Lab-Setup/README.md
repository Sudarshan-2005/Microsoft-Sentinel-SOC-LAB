---
layout: default
title: Phase 01 — Azure Lab Setup
---

# Phase 01 — Azure Lab Setup ☁️🛡️

**Platform:** Microsoft Azure / Log Analytics Workspace / Microsoft Sentinel  
**Focus:** Deploying the Azure lab environment and validating Windows Security Event collection.

---

## Objective

This phase demonstrates:

- Creating an Azure Resource Group to organize lab resources
- Creating a Log Analytics Workspace for centralized log storage
- Enabling Microsoft Sentinel on the workspace
- Provisioning a Windows Server virtual machine
- Configuring Azure Monitor Agent (AMA)
- Creating and associating a Data Collection Rule (DCR)
- Collecting Windows Security Events and validating ingestion

---

## Lab Environment

| Component | Observed configuration |
|---|---|
| Resource Group | `sentinellab` |
| Log Analytics Workspace | `sentinellab-law` |
| Workspace region | East US |
| Pricing tier | Pay-as-you-go |
| Virtual machine | `sentinel-win-vm` |
| Operating system | Windows Server 2025 Datacenter: Azure Edition |
| Initial VM creation-review screenshot | Standard B2ats_v2 (historical review evidence) |
| Confirmed deployed VM size (user-provided) | Standard F1als v7 (1 vCPU, 2 GiB) |
| Data Collection Rule | `mutiplefaild` (as displayed in screenshot) |
| Collected data | Windows Security Events |
| Event collection setting | `AllEvents` |

*Configuration clarification: The initial creation-review screenshot shows Standard B2ats_v2. The user has confirmed that the deployed VM used Standard F1als v7 (1 vCPU, 2 GiB). The earlier screenshot is retained as historical review evidence; the confirmed deployed size is recorded separately.*

---

# Part 1 — Azure Resource Setup

## 1.1 Resource Group

Created the `sentinellab` resource group to keep the lab resources organized.

![Resource Group](Images/01-resource-group-review.png)

## 1.2 Log Analytics Workspace

Created the `sentinellab-law` workspace in East US using the Pay-as-you-go pricing tier.

![Workspace creation](Images/02-log-analytics-review-create.png)

## 1.3 Workspace Deployment

Verified that the Log Analytics Workspace deployment completed.

![Workspace deployment](Images/03-log-analytics-deployment-complete.png)

## 1.4 Log Analytics Workspace Overview

Reviewed the deployed workspace and its configuration.

![Workspace overview](Images/04-log-analytics-workspace-overview.png)

## 1.5 Microsoft Sentinel

Opened Microsoft Sentinel and verified the workspace environment.

![Microsoft Sentinel](Images/05-microsoft-sentinel-overview.png)

---

# Part 2 — Windows Server Virtual Machine

## 2.1 VM Configuration

Configured the Windows Server virtual machine named `sentinel-win-vm`.

![VM settings](Images/06-windows-vm-create-settings.png)

## 2.2 Review and Create

Reviewed the VM configuration before deployment. The initial review screen shows Standard B2ats_v2. The deployed VM was later confirmed as Standard F1als v7 (1 vCPU, 2 GiB).

![VM review](Images/07-windows-vm-review-create.png)

## 2.3 VM Overview

Reviewed the deployed virtual machine and its status.

![VM overview](Images/08-windows-vm-overview-initial.png)

## 2.4 Network Settings

Reviewed the virtual machine network configuration.

![VM network](Images/09-vm-network-settings.png)

## 2.5 Network Security Group

Reviewed the Network Security Group rules associated with the VM.

![NSG rules](Images/10-network-security-group-rules.png)

## 2.6 Remote Desktop Connection

A Remote Desktop connection warning was shown while connecting to the lab VM.

![RDP warning](Images/11-rdp-connection-warning.png)

---

# Part 3 — Microsoft Sentinel Data Collection

## 3.1 Sentinel Content Hub

Opened the Sentinel Content Hub solution installation workflow.

![Content Hub](Images/12-sentinel-content-hub-installing-solution.png)

## 3.2 Windows Security Events via AMA

Selected the Windows Security Events via AMA data connector.

![Windows connector](Images/13-windows-security-events-ama-connector.png)

## 3.3 Data Collection Rule

Reviewed the Data Collection Rule configuration for Windows Security Events.

![DCR configuration](Images/14-data-collection-rule-review.png)

## 3.4 Azure Monitor Agent

Reviewed the AMA extension status on the virtual machine.

![AMA extension](Images/15-ama-extension-installed.png)

## 3.5 Final VM Overview

Reviewed the later VM overview. The deployed size was confirmed as Standard F1als v7 (1 vCPU, 2 GiB); the earlier B2ats_v2 review screenshot is retained as historical evidence.

![Final VM overview](Images/16-windows-vm-final-overview.png)

## 3.6 Security Events Received

The connector screenshot displays a Connected status and 154 SecurityEvents received.

![Security Events received](Images/17-security-events-data-received.png)

---

# Validation Summary

- [x] Resource Group creation evidence
- [x] Log Analytics Workspace deployment evidence
- [x] Microsoft Sentinel workspace evidence
- [x] Windows VM creation and overview evidence
- [x] AMA connector and extension evidence
- [x] DCR configuration evidence
- [x] Security Events connector shows Connected
- [x] Screenshot evidence shows 154 SecurityEvents received

## Key Skills Demonstrated

- Azure resource organization
- Log Analytics Workspace deployment
- Microsoft Sentinel workspace setup
- Windows Server VM provisioning
- Azure Monitor Agent awareness
- Data Collection Rule configuration
- Windows Security Event collection validation

## Recommended Final Validation

Run a fresh query in the Log Analytics workspace and confirm that recent records are still arriving:

```kusto
SecurityEvent
| sort by TimeGenerated desc
| take 20
```

Capture the query and its latest results as additional evidence.

---

## Disclaimer

All activities were performed in a controlled lab environment. Review screenshots for sensitive information before publishing the repository.
