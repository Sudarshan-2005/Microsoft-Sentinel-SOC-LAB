# Phase 07 – SOC Automation and Workbooks

## 1. Overview

This phase demonstrates Microsoft Sentinel incident automation, an Azure Logic Apps notification playbook, and security monitoring workbooks. The folder follows the established earlier-phase format: `README.md`, `index.md`, `queries.kql`, and numbered screenshots grouped under `Images/`.

## 2. Environment

| Component | Value |
|---|---|
| SIEM | Microsoft Sentinel |
| Log Analytics workspace | `sentinellab-law` |
| Resource group | `sentinellab` |
| Logic App | `SOC-L1-Incident-Response-Playbook` |
| Logic App plan | Consumption – Multi-tenant |
| Workflow type | Stateful |
| Region | North Central US |
| Email connector | Outlook.com – Send an email (V2) |

## 3. Part 1 – Automation Rules

### 3.1 Configure incident automation rules

Three automation rules were configured and shown enabled. Each uses the **When incident is created** trigger and the **Severity = Medium** condition.

| Rule name | Action | Configured value |
|---|---|---|
| `SOC-L1-New-Incident-Tagging` | Add tag | `SOC-L1-Reviewed` |
| `SOC-L1-Incident-Assignment` | Assign owner | Configured user account |
| `SOC-L1-Incident-Status-Update` | Change status | `Active` |

The documented rule order is tagging (1), assignment (2), and status update (3).

**Evidence**

![Create automation rule](Images/Part-1-Automation-Rules/P1-01-create-automation-rule.png)

![Configure automation action](Images/Part-1-Automation-Rules/P1-02-configure-automation-rule-action.png)

![Edit automation rule](Images/Part-1-Automation-Rules/P1-03-edit-automation-rule.png)

![Review automation rule settings](Images/Part-1-Automation-Rules/P1-04-review-automation-rule-settings.png)

![Automation rules list](Images/Part-1-Automation-Rules/P1-05-automation-rules-list.png)

![Create next automation rule](Images/Part-1-Automation-Rules/P1-06-create-next-automation-rule.png)

![Incident assignment rule](Images/Part-1-Automation-Rules/P1-07-configure-incident-assignment-rule.png)

![Automation overview](Images/Part-1-Automation-Rules/P1-08-automation-rules-overview.png)

### 3.2 Configure the playbook automation rule

A fourth rule, `SOC-L1-Run-Incident-Playbook`, was configured to run `SOC-L1-Incident-Response-Playbook` when a new Medium-severity incident is created. The rule was shown enabled.

![Run playbook automation rule](Images/Part-1-Automation-Rules/P1-09-configure-playbook-automation-rule.png)

![Enabled automation rules and playbook](Images/Part-1-Automation-Rules/P1-10-enabled-automation-rules-and-playbook.png)

### 3.3 Review incident results

The Sentinel Incidents screenshot shows two open Medium-severity incidents. Both display the `SOC-L1-Reviewed` tag, an assigned owner and Active status.

![Sentinel incidents after automation](Images/Part-1-Automation-Rules/P1-11-sentinel-incidents-after-automation.png)

**Part 1 result:** Four automation rules were configured and shown enabled. The incident list is consistent with the intended tagging, assignment and status actions. Individual rule execution logs were not captured, so the documentation claims configuration and enabled status, not separate execution telemetry for every rule.

## 4. Part 2 – Logic Apps and Sentinel Playbook

### 4.1 Create the Logic App

A Consumption multi-tenant Logic App was created in resource group `sentinellab`, in North Central US, with a Stateful workflow.

- Resource: `SOC-L1-Incident-Response-Playbook`
- Trigger: Microsoft Sentinel incident
- Action: Outlook.com – Send an email (V2)

![Create Logic App](Images/Part-2-Playbooks/P2-01-create-logic-app.png)

![Logic App settings](Images/Part-2-Playbooks/P2-02-logic-app-workflow-settings.png)

![Logic App resource overview](Images/Part-2-Playbooks/P2-03-logic-app-resource-overview.png)

### 4.2 Configure the Sentinel trigger and email action

The workflow contains a Microsoft Sentinel incident trigger followed by an Outlook.com email action.

Email subject:

`SOC Alert – New Microsoft Sentinel Incident`

Dynamic incident details included in the email:
- Incident title
- Incident severity
- Incident status

![Sentinel incident trigger](Images/Part-2-Playbooks/P2-04-add-sentinel-trigger.png)

![Email action configuration](Images/Part-2-Playbooks/P2-05-configure-email-action.png)

![Dynamic incident content](Images/Part-2-Playbooks/P2-06-email-action-dynamic-content.png)

![Workflow structure](Images/Part-2-Playbooks/P2-07-workflow-trigger-and-email-action.png)

![Workflow code review](Images/Part-2-Playbooks/P2-08-workflow-code-review.png)

### 4.3 Execute and validate the playbook

The Run History screenshot shows a successful execution on December 27, 2026. The Microsoft Sentinel trigger and email action both show successful status. The corresponding email is visible in Outlook and contains the incident title, severity and status.

![Successful playbook run](Images/Part-2-Playbooks/P2-09-successful-playbook-run-history.png)

![Received incident notification](Images/Part-2-Playbooks/P2-10-outlook-incident-notification.png)

**Part 2 result:** Successful test execution and email receipt are evidenced.

**Limitation:** The workflow designer screenshot displayed **Draft** status. Successful test execution is verified, but publication and continuous live operation are not claimed as verified. The configured email connector was Outlook.com, not Office 365.

## 5. Part 3 – Sentinel Workbooks

### 5.1 Create a workbook

A workbook was created in workspace `sentinellab-law`, using Log Analytics as its data source.

![Create workbook](Images/Part-3-Workbooks/P3-01-create-new-workbook.png)

### 5.2 Security and incident dashboard

The `SecurityIncident` table was used to summarize incidents by severity and status.

**Incident count by severity**

```kusto
SecurityIncident
| where TimeGenerated >= ago(15d)
| summarize IncidentCount = count() by Severity
| order by IncidentCount desc
```

The displayed query result showed **Medium: 36** for the selected 15-day query period.

**Incident count by status**

```kusto
SecurityIncident
| where TimeGenerated >= ago(15d)
| summarize IncidentCount = count() by Status
| order by IncidentCount desc
```

The displayed chart showed:
- New: 27
- Active: 9

These are historical values visible in the screenshots, not current live totals.

![Security monitoring workbook](Images/Part-3-Workbooks/P3-03-security-monitoring-workbook.png)

![Incident status query](Images/Part-3-Workbooks/P3-04-incident-status-query.png)

![Incident severity workbook item](Images/Part-3-Workbooks/P3-05-incident-severity-workbook-item.png)

![Saved incident dashboard](Images/Part-3-Workbooks/P3-07-saved-incident-dashboard.png)

### 5.3 Failed-login visualization and alert trends

The `SecurityEvent` table was queried for Windows failed logon events, Event ID 4625.

```kusto
SecurityEvent
| where EventID == 4625
| where TimeGenerated >= ago(15d)
| summarize FailedLogins = count() by bin(TimeGenerated, 1d)
| order by TimeGenerated asc
```

The screenshot showed a total of **75 failed-login events** for the selected 15-day query period and a daily time-series visualization.

![Failed-login query and results](Images/Part-3-Workbooks/P3-02-failed-login-query-and-results.png)

![Failed-login query visualization](Images/Part-3-Workbooks/P3-06-failed-login-query-visualization.png)

![Failed-login query results](Images/Part-3-Workbooks/P3-08-failed-login-query-results.png)

![Failed-login trend chart](Images/Part-3-Workbooks/P3-09-failed-login-trend-chart.png)

![Failed-login trends final view](Images/Part-3-Workbooks/P3-12-failed-login-trends-final-view.png)

### 5.4 Dashboard filtering – time-range parameter

A workbook parameter was created:

| Setting | Value |
|---|---|
| Parameter name | `TimeRange` |
| Display name | `Time Range` |
| Parameter type | Time range picker |
| Displayed selection | Last 90 days |

![Create time-range parameter](Images/Part-3-Workbooks/P3-10-create-time-range-parameter.png)

![Saved time-range parameter](Images/Part-3-Workbooks/P3-11-time-range-parameter-saved.png)

**Limitation:** The screenshots prove that the parameter was created and saved. They do not prove that it was connected to the failed-login KQL query. The evidenced query still uses a fixed `ago(15d)` filter. Dynamic query filtering is therefore not claimed as verified.

## 6. KQL Query Library

The three queries used for the workbook screenshots are saved in [`queries.kql`](queries.kql):
1. Daily failed-login counts (Event ID 4625).
2. Incident counts by severity.
3. Incident counts by status.

## 7. Final Phase 07 Status

| Topic | Status | Evidence-based note |
|---|---|---|
| 1. Automation Rule Creation | Configured | Rules shown in Sentinel automation list |
| 2. Incident Assignment | Configured | Owner action configured; incident list shows owner |
| 3. Incident Tagging | Configured | Tag action configured; incident list shows tag |
| 4. Incident Status Updates | Configured | Active status action configured; incident list shows Active |
| 5. Logic Apps Overview | Completed | Consumption multi-tenant Logic App created |
| 6. Sentinel Playbook Creation | Configured and test-run | Sentinel trigger and email action present |
| 7. Email Notifications and Incident Response Automation | Test verified | Successful email notification received |
| 8. Playbook Execution and Validation | Test verified | Successful run history; publication/live state not verified |
| 9. Workbook Creation | Completed | Workbook items created and saved |
| 10. Security and Incident Dashboard | Completed | Incident severity/status query results and visualization |
| 11. Failed Login Visualization and Alert Trends | Completed | Event ID 4625 trend chart |
| 12. Dashboard Filtering | Partially completed | Parameter created; query binding not verified |

## 8. Evidence Index

All screenshots are stored under `Images/` and embedded beside their matching implementation steps.

### Part 1 – Automation Rules
| Evidence file | What it demonstrates |
|---|---|
| `P1-01-create-automation-rule.png` | New automation rule |
| `P1-02-configure-automation-rule-action.png` | Automation action |
| `P1-03-edit-automation-rule.png` | Rule editing |
| `P1-04-review-automation-rule-settings.png` | Rule settings |
| `P1-05-automation-rules-list.png` | Automation rules list |
| `P1-06-create-next-automation-rule.png` | Additional rule creation |
| `P1-07-configure-incident-assignment-rule.png` | Incident assignment |
| `P1-08-automation-rules-overview.png` | Automation overview |
| `P1-09-configure-playbook-automation-rule.png` | Run-playbook rule |
| `P1-10-enabled-automation-rules-and-playbook.png` | Enabled rules and playbook |
| `P1-11-sentinel-incidents-after-automation.png` | Incident list and visible properties |

### Part 2 – Playbooks
| Evidence file | What it demonstrates |
|---|---|
| `P2-01-create-logic-app.png` | Logic App creation |
| `P2-02-logic-app-workflow-settings.png` | Workflow settings |
| `P2-03-logic-app-resource-overview.png` | Created Logic App |
| `P2-04-add-sentinel-trigger.png` | Sentinel trigger |
| `P2-05-configure-email-action.png` | Outlook email action |
| `P2-06-email-action-dynamic-content.png` | Dynamic incident fields |
| `P2-07-workflow-trigger-and-email-action.png` | Workflow structure |
| `P2-08-workflow-code-review.png` | Workflow code view |
| `P2-09-successful-playbook-run-history.png` | Successful test run |
| `P2-10-outlook-incident-notification.png` | Received email |

### Part 3 – Workbooks
| Evidence file | What it demonstrates |
|---|---|
| `P3-01-create-new-workbook.png` | Workbook creation |
| `P3-02-failed-login-query-and-results.png` | Failed-login query |
| `P3-03-security-monitoring-workbook.png` | Security monitoring workbook |
| `P3-04-incident-status-query.png` | Incident status query |
| `P3-05-incident-severity-workbook-item.png` | Severity query/workbook item |
| `P3-06-failed-login-query-visualization.png` | Failed-login visualization |
| `P3-07-saved-incident-dashboard.png` | Saved incident dashboard |
| `P3-08-failed-login-query-results.png` | Failed-login query results |
| `P3-09-failed-login-trend-chart.png` | Failed-login trend chart |
| `P3-10-create-time-range-parameter.png` | Parameter creation |
| `P3-11-time-range-parameter-saved.png` | Saved parameter |
| `P3-12-failed-login-trends-final-view.png` | Final trend view |

## 9. Security and Documentation Notes

- Review and redact account identifiers, email addresses, subscription details and other tenant information before public GitHub upload.
- Never upload credentials, access tokens, private keys or connection strings.
- Workbook counts are historical query results from the screenshots.
- Successful playbook test execution does not prove publication or continuous operation.
- The time-range parameter was created, but dynamic query binding was not evidenced.

## 10. Conclusion

Phase 07 provided hands-on experience with Microsoft Sentinel automation rules, Azure Logic Apps, email-based incident notification, KQL-driven workbooks, incident visualizations and failed-login trend monitoring.

The documentation records the implemented configuration and screenshot evidence while identifying the two unverified items: published/live playbook operation and dynamic time-range filtering.

**Phase 07 – SOC Automation and Workbooks: Core activities completed and documented.**
