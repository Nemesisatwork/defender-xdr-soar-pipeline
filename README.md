# Microsoft Defender XDR & Logic Apps SOAR Pipeline

End-to-end threat detection, telemetry onboarding verification, KQL enrichment, and automated Microsoft Teams incident dispatch for Microsoft Defender XDR.

---

## Architecture

```mermaid
flowchart LR
    A["Endpoint & Identity Telemetry (MDE / Entra ID)"] --> B["Microsoft Defender XDR"]
    B --> C["Alert / Incident Trigger"]
    C --> D["Azure Logic App Workflow"]
    D --> E["Graph Security Enrichment & KQL Context"]
    E --> F{"Severity >= Threshold?"}
    F -- "Yes" --> G["Adaptive Card Formatter"]
    G --> H["Microsoft Teams SOC Triage Channel"]
    F -- "No" --> I["Log & Close Low-Priority Route"]
```

---

## Repository Structure

```text
.
├── .github/workflows/ci.yml                  # Automated JSON, KQL, sanitization, and unit tests
├── config/pipeline.example.json              # Tunable tenant, lookback, and SLA routing thresholds
├── logic_apps/teams_alert_enrichment_workflow.json  # Sanitized Azure Logic Apps SOAR template
├── onboarding/
│   ├── tenant_baseline_checklist.md          # Tenant, RBAC, MDE, and identity onboarding steps
│   └── verify_onboarding.ps1                 # Sensor & OnboardingState readiness check (PowerShell)
├── queries/kql/
│   ├── alert_enrichment.kql                  # Modular KQL alert + entity enrichment query
│   └── stale_sensor_health.kql               # Proactive onboarded endpoint heartbeat audit
├── samples/sample_defender_incident.json     # Synthetic Defender XDR incident fixture
├── scripts/validate_pipeline.py              # Local & CI schema/sanitization validator
├── src/teams_card_builder.py                 # Teams Adaptive Card v1.4 builder and severity router
└── tests/test_pipeline.py                    # Unit tests for routing, card rendering, and validators
```

---

## Quick Start

1. **Verify endpoint onboarding on pilot machines (Windows PowerShell):**
   ```powershell
   .\onboarding\verify_onboarding.ps1 -OutputPath .\onboarding-status.json
   ```
2. **Copy and customize configuration:**
   ```bash
   cp config/pipeline.example.json config/pipeline.json
   ```
   Populate `tenantId`, `workspaceName`, and store your real Teams webhook URL in Azure Key Vault before deploying `logic_apps/teams_alert_enrichment_workflow.json`.
3. **Render a sample Teams Adaptive Card locally:**
   ```bash
   python src/teams_card_builder.py samples/sample_defender_incident.json
   ```
4. **Run validation and tests:**
   ```bash
   python scripts/validate_pipeline.py
   python -m unittest discover -s tests -v
   ```
