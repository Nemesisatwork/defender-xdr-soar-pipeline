# SOAR Playbooks Architecture (Azure Logic Apps)

Playbooks are split by trigger scope so enrichment happens per alert while analyst notifications fire once per correlated incident.

| Playbook Pattern | Trigger | Role |
| --- | --- | --- |
| `Get-VirusTotalIPReport-AlertTriggered` | Sentinel Alert | Extracts IPv4 entities and attaches VirusTotal reputation to alert comments |
| `Get-VirusTotalFileInfo-AlertTriggered` | Sentinel Alert | Extracts file SHA256/MD5 entities and fetches malware analysis summaries |
| `Get-VirusTotalDomainReport-AlertTriggered` | Sentinel Alert | Extracts domain/FQDN entities and returns URL categorization metrics |
| `Send-incident-Teams-Adaptive-Card-with-XDR-Portal-links` | Sentinel Incident | Posts formatted Adaptive Card + deep-link to SOC Teams channel |
| `Send-incident-email-with-XDR-Portal-links` | Sentinel Incident | Sends formatted incident summary + remediation links to SOC distribution list |
| `HTTP-triggered-logic-app` | HTTP Request | Thread-aware Teams reply router (appends to existing `TeamsMsg:` thread or starts a new one) |

Exported definitions in this folder: the VirusTotal IP alert playbook, the Teams Adaptive Card incident playbook, and the HTTP Teams thread-reply orchestrator. The file, domain and email playbooks are documented here but not yet exported.

Restrict the HTTP-triggered playbooks to known callers with `--access-control` (see `deploy/README.md`).
