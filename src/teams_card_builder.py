"""Build sanitized Microsoft Teams Adaptive Cards from Defender XDR incidents.

Local preview only: the deployed card is defined in logic_apps/teams_alert_enrichment_workflow.json.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

SEVERITY_COLORS: dict[str, str] = {
    "High": "Attention",
    "Medium": "Warning",
    "Low": "Accent",
    "Informational": "Default",
}

SEVERITY_RANK: dict[str, int] = {
    "Informational": 0,
    "Low": 1,
    "Medium": 2,
    "High": 3,
}

DEFAULT_SLA_MINUTES: dict[str, int] = {
    "High": 15,
    "Medium": 60,
    "Low": 240,
    "Informational": 1440,
}


def should_route_incident(severity: str, minimum_severity: str = "Medium") -> bool:
    """Return True when an incident severity meets or exceeds the routing threshold."""
    return SEVERITY_RANK.get(severity, -1) >= SEVERITY_RANK.get(minimum_severity, 2)


def _format_entity_list(values: list[str] | None, fallback: str = "None") -> str:
    """Format an entity list concisely without exceeding card readability."""
    cleaned = [str(item).strip() for item in (values or []) if str(item).strip()]
    if not cleaned:
        return fallback
    if len(cleaned) <= 5:
        return ", ".join(cleaned)
    return f"{', '.join(cleaned[:5])} (+{len(cleaned) - 5} more)"


def build_teams_card(
    incident: dict[str, Any],
    portal_base_url: str = "https://security.microsoft.com/incidents",
    sla_minutes_map: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Convert an enriched Defender XDR incident payload into a Teams Adaptive Card."""
    incident_id = str(incident.get("incidentId", "UNKNOWN")).strip() or "UNKNOWN"
    title = str(incident.get("title", "Untitled Defender XDR Incident")).strip()
    severity = str(incident.get("severity", "Medium")).strip()
    color = SEVERITY_COLORS.get(severity, "Default")

    sla_map = sla_minutes_map or DEFAULT_SLA_MINUTES
    sla_minutes = sla_map.get(severity, 60)

    entities = incident.get("entities") or {}
    mitre = incident.get("mitreTechniques") or []
    enrichment = incident.get("enrichment") or {}

    facts = [
        {"title": "Incident ID", "value": incident_id},
        {"title": "Severity / SLA", "value": f"{severity} ({sla_minutes} min)"},
        {"title": "Affected Devices", "value": _format_entity_list(entities.get("devices"))},
        {"title": "Affected Accounts", "value": _format_entity_list(entities.get("accounts"))},
        {"title": "Source / Remote IPs", "value": _format_entity_list(entities.get("remoteIPs"))},
        {"title": "MITRE ATT&CK", "value": _format_entity_list(mitre)},
        {"title": "Prior Alerts (24h)", "value": str(enrichment.get("priorAlerts24h", 0))},
    ]

    summary_note = str(enrichment.get("summary", "")).strip()
    body: list[dict[str, Any]] = [
        {
            "type": "TextBlock",
            "size": "Medium",
            "weight": "Bolder",
            "color": color,
            "wrap": True,
            "text": f"[{severity}] Defender XDR Incident #{incident_id}: {title}",
        },
        {
            "type": "FactSet",
            "facts": facts,
        },
    ]

    if summary_note:
        body.append(
            {
                "type": "TextBlock",
                "wrap": True,
                "spacing": "Medium",
                "text": f"Enrichment Context: {summary_note}",
            }
        )

    portal_url = f"{portal_base_url.rstrip('/')}/{quote(incident_id, safe='')}"

    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": body,
                    "actions": [
                        {
                            "type": "Action.OpenUrl",
                            "title": "Investigate in Defender XDR",
                            "url": portal_url,
                        }
                    ],
                },
            }
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Render a Teams Adaptive Card from a Defender XDR incident JSON.")
    parser.add_argument("input_json", type=Path, help="Path to normalized incident JSON file.")
    parser.add_argument("--min-severity", default="Medium", help="Minimum severity threshold (default: Medium).")
    args = parser.parse_args()

    incident = json.loads(args.input_json.read_text(encoding="utf-8"))
    severity = str(incident.get("severity", "Medium"))
    if not should_route_incident(severity, args.min_severity):
        print(json.dumps({"routed": False, "reason": f"Severity {severity} below {args.min_severity}"}, indent=2))
        return 0

    card = build_teams_card(incident)
    print(json.dumps(card, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
