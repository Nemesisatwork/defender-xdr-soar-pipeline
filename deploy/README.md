# Deploying the Logic Apps

The files in `logic_apps/` are workflow **definitions** only. They hold no API connections and no secret values, so each playbook needs three steps: create it, connect it, then supply secrets. Replace every `<PLACEHOLDER>`.

## 1. Create the workflow

Either paste the file into a new Consumption Logic App (**Logic app code view**), or use the CLI:

```powershell
az logic workflow create `
  --resource-group <RESOURCE_GROUP> --name Get-VirusTotalIPReport-AlertTriggered `
  --location <REGION> --definition ../logic_apps/vt_ip_enrichment_workflow.json
```

If the CLI rejects the file, wrap its contents as `{"definition": <file contents>}`. The `az logic` extension has changed the format it expects between versions.

## 2. Create the API connections

The VirusTotal and thread-reply playbooks call connectors through `$connections`. That parameter is declared empty so the definition saves. Open each playbook in the designer and sign in on the actions that need a connection:

| Playbook | Connection |
| --- | --- |
| `vt_ip_enrichment_workflow.json` | Microsoft Sentinel (`azuresentinel`) |
| `teams_thread_reply_workflow.json` | Microsoft Teams (`teams`) |
| `teams_alert_enrichment_workflow.json` | None. It uses its managed identity for Graph, which needs `SecurityIncident.Read.All` |

## 3. Supply secrets

Set `virusTotalApiKey` and `teamsWebhookUrl` (both `securestring`) in the playbook's **Parameters**, or deploy through an ARM/Bicep parameters file with a Key Vault reference. Never write them into the JSON. Both are hidden from run history.

## Restrict HTTP-triggered playbooks

The Teams playbooks start from an HTTP request, and anyone with the trigger URL can call them. Limit callers to known IP ranges:

```powershell
az logic workflow create `
  --resource-group <RESOURCE_GROUP> --name <PLAYBOOK_NAME> --location <REGION> `
  --definition ../logic_apps/teams_thread_reply_workflow.json `
  --access-control '{"triggers":{"allowedCallerIpAddresses":[{"addressRange":"<CALLER_CIDR>"}]}}'
```

shortcut: manual steps only, no Bicep/ARM template; upgrade when deploying more than one environment.
