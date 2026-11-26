# Detection Engineering as Code (Azure Bicep)

This module demonstrates promoting validated Sentinel scheduled analytics rules from Content Hub templates into version-controlled Bicep templates.

## Validate & Preview

```powershell
# Compile-check syntax locally
az bicep build --file bicep/deploy-analytics-rules.bicep

# Preview changes without modifying the workspace
az deployment group what-if `
  --resource-group <RESOURCE_GROUP> `
  --template-file bicep/deploy-analytics-rules.bicep `
  --parameters workspaceName=<WORKSPACE_NAME>
```

## Deploy

Run from a service principal holding **Microsoft Sentinel Contributor** scoped to the target resource group:

```powershell
az deployment group create `
  --resource-group <RESOURCE_GROUP> `
  --template-file bicep/deploy-analytics-rules.bicep `
  --parameters workspaceName=<WORKSPACE_NAME>
```
