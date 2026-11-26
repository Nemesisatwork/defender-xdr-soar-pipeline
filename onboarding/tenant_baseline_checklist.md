# Defender XDR Tenant & Onboarding Baseline Checklist

Use this baseline before enabling automated SOAR routing so every alert carries reliable device, identity, and user context.

## 1. Tenant Provisioning & Licensing
- [ ] Verify Microsoft 365 E5 / Defender Suite licensing in Microsoft Entra ID.
- [ ] Initialize Microsoft Defender XDR portal (`https://security.microsoft.com`) and select primary data residency region.
- [ ] Enable **Unified RBAC** for SOC Tier 1, Tier 2, and Detection Engineering roles (least-privilege separation between triage read and live response actions).
- [ ] Connect Microsoft Defender XDR alerts and raw telemetry (`DeviceEvents`, `DeviceProcessEvents`, `IdentityLogonEvents`) to Microsoft Sentinel.

## 2. Endpoint Onboarding (Microsoft Defender for Endpoint)
- [ ] Download tenant onboarding package (Group Policy / Intune / MDM / local lab script).
- [ ] Deploy onboarding to pilot workstation and server groups before broad rollout.
- [ ] Validate sensor health (`Sense` service running, `OnboardingState = 1`) using `onboarding/verify_onboarding.ps1`.
- [ ] Confirm automated attack surface reduction (ASR) rules start in **Audit** mode prior to **Block** mode.

## 3. Identity Onboarding (Entra ID & Defender for Identity)
- [ ] Enable Microsoft Entra ID Protection risk detections and risky sign-in telemetry.
- [ ] Deploy Defender for Identity sensors on domain controllers (if hybrid Active Directory is present).
- [ ] Configure Action Accounts and verify SAM-R / LDAP / Kerberos visibility without impacting DC CPU budgets.

## 4. SOAR Integration Readiness
- [ ] Register a least-privilege Managed Identity or App Registration with `SecurityIncident.Read.All` and `SecurityAlert.Read.All` permissions.
- [ ] Provision a dedicated Microsoft Teams SOC Triage channel and store the Incoming Webhook / Workflows URL in Azure Key Vault.
- [ ] Test end-to-end enrichment and card rendering against `samples/sample_defender_incident.json` before attaching production incidents.
