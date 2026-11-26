# Hybrid Log Ingestion (Azure Arc + AMA + CEF)

This module documents the hybrid syslog/CEF collection path into Microsoft Sentinel's `CommonSecurityLog` table.

## Pipeline Flow

```text
[CEF Source / Simulator]
        │  UDP :514 (local4.info)
        ▼
[Rsyslog Forwarder]
        │  TCP :28330 (loopback)
        ▼
[Azure Monitor Agent (AMA)]
        │  HTTPS :443 (Azure Arc Managed Identity)
        ▼
[Log Analytics Workspace / Microsoft Sentinel]
        │
        ▼
(CommonSecurityLog Table)
```

## Rapid Verification Commands (Linux Forwarder)

```bash
# 1. Verify Azure Arc identity connectivity
sudo azcmagent show

# 2. Confirm AMA service health
systemctl status azuremonitoragent

# 3. Verify Rsyslog inbound UDP 514 binding
sudo ss -lunp | grep 514

# 4. Confirm Rsyslog -> AMA TCP 28330 local handoff
sudo ss -ltnp | grep 28330
```

## Synthetic Traffic Generation (Safe Testing)

```bash
# Validate CEF payloads without sending UDP packets
python src/cef_generator.py --dry-run --count 5

# Emit synthetic IPS blade events to local Rsyslog
python src/cef_generator.py --dest 127.0.0.1 --port 514 --scenario ips --count 10
```
