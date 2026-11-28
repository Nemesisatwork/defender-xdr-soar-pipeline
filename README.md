# Microsoft Defender XDR + Sentinel Unified SecOps & SOAR Pipeline

Sanitized reference implementation for deploying unified Microsoft Defender XDR + Microsoft Sentinel security operations: endpoint/identity onboarding verification, hybrid Azure Arc + AMA CEF ingestion, KQL alert enrichment/health checks, and 6-playbook Azure Logic Apps SOAR automation.

*(Detection and hypothesis-driven hunting queries are maintained separately in [kql-threat-hunting](https://github.com/Nemesisatwork/kql-threat-hunting).)*

---

## Architecture

```mermaid
flowchart LR
    A["Endpoints & Identity (MDE / MDI / Entra ID)"] --> B["Microsoft Defender XDR"]
    C["Hybrid Linux Forwarder (Azure Arc + AMA + Rsyslog)"] --> D["Microsoft Sentinel (CommonSecurityLog)"]
    B <--> D
    D --> E["Alerts & Correlated Incidents"]
    E --> F["Alert-Triggered Enrichment (VirusTotal IP / File / Domain)"]
    E --> G["Incident-Triggered Notifications (Teams Card / Email)"]
    G --> H["HTTP Teams Thread Reply Orchestrator"]
```

---

## Repository Structure

```text
.
├── .github/workflows/ci.yml                         # Automated schema, KQL, sanitization, and unit tests
├── config/pipeline.example.json                     # Tunable tenant, lookback, and SLA routing thresholds
├── hybrid_cef/README.md                             # Azure Arc + AMA + Rsyslog CEF pipeline guide
├── logic_apps/
│   ├── README.md                                    # 6-playbook SOAR architecture (alert, incident, HTTP)
│   ├── teams_alert_enrichment_workflow.json         # Incident-triggered Adaptive Card workflow
│   ├── teams_thread_reply_workflow.json             # HTTP-triggered Teams thread reply orchestrator
│   └── vt_ip_enrichment_workflow.json               # Alert-triggered VirusTotal IP enrichment workflow
├── onboarding/
│   ├── tenant_baseline_checklist.md                 # Tenant, unified RBAC, MDE, and workload baseline
│   └── verify_onboarding.ps1                        # Sensor & OnboardingState readiness check (PowerShell)
├── queries/kql/
│   ├── alert_enrichment.kql                         # Modular KQL alert + entity enrichment query
│   └── stale_sensor_health.kql                      # Proactive onboarded endpoint heartbeat audit
├── samples/sample_defender_incident.json            # Synthetic Defender XDR incident fixture
├── scripts/validate_pipeline.py                     # Local & CI schema/KQL/sanitization validator
├── src/
│   ├── cef_generator.py                             # Synthetic Check Point CEF simulator (--dry-run / UDP)
│   └── teams_card_builder.py                        # Teams Adaptive Card v1.4 builder and severity router
└── tests/test_pipeline.py                           # Unit tests for routing, card rendering, CEF, and checks
```

---

## Quick Start

1. **Verify endpoint onboarding on pilot Windows machines:**
   ```powershell
   .\onboarding\verify_onboarding.ps1 -OutputPath .\onboarding-status.json
   ```
2. **Validate CEF log generation (dry-run, no packets sent):**
   ```bash
   python src/cef_generator.py --dry-run --scenario ips --count 5
   ```
3. **Render a sample Teams Adaptive Card locally:**
   ```bash
   python src/teams_card_builder.py samples/sample_defender_incident.json
   ```
4. **Run validation (JSON, KQL, secret/GUID sanitization) and unit tests:**
   ```bash
   python scripts/validate_pipeline.py
   python -m unittest discover -s tests -v
   ```

---

## License

Released under the [MIT License](LICENSE).
