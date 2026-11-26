"""Validate Defender XDR SOAR repository files, schemas, and sanitization."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_PATTERNS = [
    (re.compile(r"https://[a-z0-9-]+\.webhook\.office\.com/webhookb2/[a-f0-9-]{16,}", re.I), "Live Teams webhook URL"),
    (re.compile(r"SharedAccessKey=[A-Za-z0-9+/=]{16,}"), "Azure SAS key"),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "Hardcoded GUID"),
    (re.compile(r"[A-Za-z0-9._%+-]+@(?:outlook|gmail|hotmail)\.[a-z]{2,}", re.I), "Personal email address"),
]


def validate_json_files() -> list[str]:
    """Ensure all checked-in JSON artifacts parse cleanly."""
    errors: list[str] = []
    for path in sorted(ROOT.rglob("*.json")):
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"Invalid JSON in {path.relative_to(ROOT)}: {exc}")
    return errors


def validate_kql_files() -> list[str]:
    """Verify KQL files start with tunable parameters and contain no Markdown fences."""
    errors: list[str] = []
    for path in sorted((ROOT / "queries" / "kql").glob("*.kql")):
        text = path.read_text(encoding="utf-8")
        if "```" in text:
            errors.append(f"Markdown fence found in {path.relative_to(ROOT)}")
        if "let " not in text:
            errors.append(f"Missing top-of-file 'let' configuration in {path.relative_to(ROOT)}")
    return errors


def validate_bicep_files() -> list[str]:
    """Verify Bicep files exist and parameterize workspaceName."""
    errors: list[str] = []
    bicep_files = sorted((ROOT / "bicep").glob("*.bicep"))
    if not bicep_files:
        errors.append("Missing Bicep analytics rule templates in bicep/")
    for path in bicep_files:
        text = path.read_text(encoding="utf-8")
        if "param workspaceName string" not in text:
            errors.append(f"Missing workspaceName parameter in {path.relative_to(ROOT)}")
    return errors


def validate_sanitization() -> list[str]:
    """Ensure no live secrets, GUIDs, personal emails, or webhook tokens are committed."""
    errors: list[str] = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or ".venv" in path.parts or "__pycache__" in path.parts or ".git" in path.parts:
            continue
        if path.suffix not in {".json", ".kql", ".py", ".ps1", ".md", ".yml", ".yaml", ".bicep"}:
            continue
        if path == Path(__file__).resolve():
            continue
        content = path.read_text(encoding="utf-8", errors="ignore")
        for pattern, label in FORBIDDEN_PATTERNS:
            if pattern.search(content):
                errors.append(f"Potential {label} found in {path.relative_to(ROOT)}")
    return errors


def main() -> int:
    errors = validate_json_files() + validate_kql_files() + validate_bicep_files() + validate_sanitization()
    if errors:
        for err in errors:
            print(f"ERROR: {err}")
        return 1
    print("All Defender XDR SOAR pipeline checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
