"""Regression tests for the repo audit findings (Logic Apps, KQL, PowerShell, validator)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import validate_pipeline

from teams_card_builder import build_teams_card


def load_workflow(name: str) -> dict:
    return json.loads((ROOT / "logic_apps" / name).read_text(encoding="utf-8"))


def find_action(actions: dict, name: str) -> dict | None:
    """Depth-first search for a named action, including If/else and Foreach bodies."""
    for key, action in actions.items():
        if key == name:
            return action
        for nested in (action.get("actions"), (action.get("else") or {}).get("actions")):
            if nested and (found := find_action(nested, name)):
                return found
    return None


def kql(name: str) -> str:
    return (ROOT / "queries" / "kql" / name).read_text(encoding="utf-8")


class TestVirusTotalPlaybook(unittest.TestCase):
    def setUp(self) -> None:
        self.wf = load_workflow("vt_ip_enrichment_workflow.json")

    def test_comment_targets_incident_from_get_incident_action(self) -> None:
        get_incident = find_action(self.wf["actions"], "Alert_-_Get_incident")
        self.assertIsNotNone(get_incident, "playbook must resolve the alert's incident first")
        comment = find_action(self.wf["actions"], "Add_Enrichment_Comment_To_Incident")
        self.assertEqual(comment["inputs"]["body"]["incidentArmId"], "@body('Alert_-_Get_incident')?['id']")

    def test_api_key_hidden_from_run_history(self) -> None:
        action = find_action(self.wf["actions"], "Query_VirusTotal_IP")
        # outputs stay visible so the downstream comment remains debuggable
        self.assertEqual(action["runtimeConfiguration"]["secureData"]["properties"], ["inputs"])

    def test_loop_is_sequential_and_skips_private_ips(self) -> None:
        loop = find_action(self.wf["actions"], "For_Each_IP_Entity")
        self.assertEqual(loop["runtimeConfiguration"]["concurrency"]["repetitions"], 1)
        self.assertEqual(loop["foreach"], "@body('Filter_Public_IPs')")
        where = find_action(self.wf["actions"], "Filter_Public_IPs")["inputs"]["where"]
        for prefix in ("'10.'", "'192.168.'", "'127.'", "'172.'", "'169.254.'"):
            self.assertIn(prefix, where)
        # Logic Apps does not short-circuit and()/or(): the octet lookup must not throw on IPv6 or null
        self.assertNotIn("item()?['Address'],", where.replace("coalesce(item()?['Address'], '')", ""))
        self.assertIn("concat(coalesce(item()?['Address'], ''), '.0.0')", where)

    def test_virustotal_call_retries_on_throttling(self) -> None:
        action = find_action(self.wf["actions"], "Query_VirusTotal_IP")
        self.assertEqual(action["inputs"]["retryPolicy"]["type"], "exponential")


class TestTeamsCardPlaybook(unittest.TestCase):
    def setUp(self) -> None:
        self.wf = load_workflow("teams_alert_enrichment_workflow.json")

    def test_webhook_url_hidden_from_run_history(self) -> None:
        action = find_action(self.wf["actions"], "Post_Enriched_Alert_To_Teams")
        self.assertEqual(action["runtimeConfiguration"]["secureData"]["properties"], ["inputs"])

    def test_card_still_posts_when_enrichment_fails(self) -> None:
        card = find_action(self.wf["actions"], "Build_Teams_Adaptive_Card")
        statuses = card["runAfter"]["Fetch_Incident_Enrichment"]
        self.assertIn("Failed", statuses)
        self.assertIn("TimedOut", statuses)
        facts = card["inputs"]["attachments"][0]["content"]["body"][1]["facts"]
        alert_count = next(f["value"] for f in facts if f["title"] == "Alert Count")
        # actions()?['outputs'] is null when Alert_Count is skipped; outputs() would throw
        self.assertEqual(alert_count, "@{coalesce(actions('Alert_Count')?['outputs'], 'unknown')}")
        # count is computed only on success, so a non-JSON error body can't break the card
        count = find_action(self.wf["actions"], "Alert_Count")
        self.assertEqual(count["runAfter"], {"Fetch_Incident_Enrichment": ["Succeeded"]})
        self.assertIn("Skipped", card["runAfter"]["Alert_Count"])

    def test_incident_id_is_url_encoded(self) -> None:
        text = json.dumps(self.wf)
        self.assertNotIn("/@{triggerBody()?['incidentId']}", text)
        self.assertEqual(text.count("@{encodeUriComponent(triggerBody()?['incidentId'])}"), 2)


class TestThreadReplyPlaybook(unittest.TestCase):
    def setUp(self) -> None:
        self.wf = load_workflow("teams_thread_reply_workflow.json")

    def test_new_thread_returns_message_id_to_caller(self) -> None:
        response = find_action(self.wf["actions"], "Return_Teams_Message_Id")
        self.assertIsNotNone(response)
        self.assertEqual(response["type"], "Response")
        self.assertIn("Create_New_Teams_Thread", json.dumps(response["inputs"]["body"]))

    def test_untrusted_text_is_html_escaped(self) -> None:
        # the Teams connector posts html; escape &, <, > so caller text can't inject markup
        for name in ("Reply_To_Existing_Teams_Thread", "Create_New_Teams_Thread"):
            body = find_action(self.wf["actions"], name)["inputs"]["body"]["body"]
            self.assertEqual(body["contentType"], "html", name)
            for entity in ("'&amp;'", "'&lt;'", "'&gt;'"):
                self.assertIn(entity, body["content"], name)


class TestWorkflowDefinitions(unittest.TestCase):
    def test_referenced_parameters_are_declared(self) -> None:
        # Logic Apps rejects a definition that references an undeclared parameter
        for path in (ROOT / "logic_apps").glob("*.json"):
            wf = json.loads(path.read_text(encoding="utf-8"))
            used = set(re.findall(r"parameters\('([^']+)'\)", json.dumps(wf)))
            self.assertEqual(used - set(wf["parameters"]), set(), path.name)

    def test_thread_id_is_url_encoded_in_reply_path(self) -> None:
        wf = load_workflow("teams_thread_reply_workflow.json")
        path = find_action(wf["actions"], "Reply_To_Existing_Teams_Thread")["inputs"]["path"]
        self.assertIn("/messages/@{encodeUriComponent(triggerBody()?['teamsMessageId'])}/replies", path)


class TestKqlQueries(unittest.TestCase):
    def test_stale_sensor_takes_latest_row_per_device(self) -> None:
        text = kql("stale_sensor_health.kql")
        self.assertRegex(text, r"summarize\s+arg_max\(Timestamp,\s*\*\)\s+by\s+DeviceId\s*\n")

    def test_stale_sensor_filters_on_latest_state(self) -> None:
        text = kql("stale_sensor_health.kql")
        self.assertGreater(text.index('OnboardingStatus == "Onboarded"'), text.index("arg_max(Timestamp, *)"))

    def test_stale_sensor_window_covers_long_silent_devices(self) -> None:
        days = int(re.search(r"let ReportWindow = (\d+)d;", kql("stale_sensor_health.kql")).group(1))
        self.assertGreaterEqual(days, 30)

    def test_alert_enrichment_drops_empty_entities(self) -> None:
        text = kql("alert_enrichment.kql")
        self.assertEqual(text.count("make_set_if("), 4)


class TestCardBuilder(unittest.TestCase):
    def test_incident_id_is_url_encoded_in_portal_link(self) -> None:
        card = build_teams_card({"incidentId": "INC/1?x", "severity": "High", "title": "t"})
        url = card["attachments"][0]["content"]["actions"][0]["url"]
        self.assertTrue(url.endswith("/INC%2F1%3Fx"), url)


class TestValidator(unittest.TestCase):
    def test_json_check_ignores_virtualenv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            venv = Path(tmp) / ".venv"
            venv.mkdir()
            (venv / "broken.json").write_text("{not json", encoding="utf-8")
            with mock.patch.object(validate_pipeline, "ROOT", Path(tmp)):
                self.assertEqual(validate_pipeline.validate_json_files(), [])


POWERSHELL = shutil.which("pwsh") or shutil.which("powershell")


@unittest.skipUnless(sys.platform == "win32" and POWERSHELL, "needs Windows PowerShell (Get-Service, HKLM)")
class TestOnboardingScript(unittest.TestCase):
    def test_not_ready_machine_exits_nonzero_with_report(self) -> None:
        result = subprocess.run(
            [POWERSHELL, "-NoProfile", "-NonInteractive", "-File",
             str(ROOT / "onboarding" / "verify_onboarding.ps1"), "-SenseServiceName", "NoSuchService"],
            capture_output=True, text=True, timeout=120, check=False,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(json.loads(result.stdout)["ReadyForSoar"])


if __name__ == "__main__":
    unittest.main()
