"""Unit tests for the Defender XDR SOAR card builder, CEF simulator, and validation."""

from __future__ import annotations

import json
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from validate_pipeline import (
    validate_json_files,
    validate_kql_files,
    validate_sanitization,
)

from cef_generator import build_cef_event, send_cef_events
from teams_card_builder import build_teams_card, should_route_incident


class TestDefenderXdrSoarPipeline(unittest.TestCase):
    def test_kql_structure(self) -> None:
        # shortcut: structural check only, real query output needs a Sentinel workspace
        for path in (ROOT / "queries" / "kql").glob("*.kql"):
            text = path.read_text(encoding="utf-8")
            for a, b in ("()", "[]"):
                self.assertEqual(text.count(a), text.count(b), f"Unbalanced {a}{b} in {path.name}")
            self.assertRegex(text, r"\|\s*(project|summarize)", f"No output stage in {path.name}")

    def test_severity_routing_thresholds(self) -> None:
        self.assertTrue(should_route_incident("High", "Medium"))
        self.assertTrue(should_route_incident("Medium", "Medium"))
        self.assertFalse(should_route_incident("Low", "Medium"))
        self.assertFalse(should_route_incident("Informational", "Medium"))

    def test_build_teams_card_from_sample(self) -> None:
        sample = json.loads((ROOT / "samples" / "sample_defender_incident.json").read_text(encoding="utf-8"))
        card = build_teams_card(sample)

        self.assertEqual(card["type"], "message")
        attachment = card["attachments"][0]
        self.assertEqual(attachment["contentType"], "application/vnd.microsoft.card.adaptive")

        body = attachment["content"]["body"]
        self.assertIn("INC-2026-0419", body[0]["text"])
        self.assertEqual(body[0]["color"], "Attention")

        actions = attachment["content"]["actions"]
        self.assertEqual(actions[0]["url"], "https://security.microsoft.com/incidents/INC-2026-0419")

    def test_entity_list_truncation(self) -> None:
        incident = {
            "incidentId": "INC-999",
            "title": "Multi-host Spray",
            "severity": "Medium",
            "entities": {
                "devices": [f"host-{i}" for i in range(7)],
                "accounts": [],
                "remoteIPs": ["203.0.113.10"],
            },
        }
        card = build_teams_card(incident)
        facts = card["attachments"][0]["content"]["body"][1]["facts"]
        devices_fact = next(f["value"] for f in facts if f["title"] == "Affected Devices")
        self.assertIn("(+2 more)", devices_fact)

    def test_cef_generator_dry_run(self) -> None:
        line = build_cef_event(scenario="ips", rng=random.Random(42))
        self.assertIn("CEF:0|Check Point|VPN-1 & FireWall-1|", line)
        self.assertIn("act=", line)

        batch = send_cef_events(dest="127.0.0.1", port=514, count=3, eps=0, scenario="all", dry_run=True)
        self.assertEqual(len(batch), 3)

    def test_repository_validators(self) -> None:
        self.assertEqual(validate_json_files(), [])
        self.assertEqual(validate_kql_files(), [])
        self.assertEqual(validate_sanitization(), [])


if __name__ == "__main__":
    unittest.main()
