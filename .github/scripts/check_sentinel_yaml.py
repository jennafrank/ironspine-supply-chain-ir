#!/usr/bin/env python3
"""Check the Sentinel scheduled analytics rules for the fields the Azure-Sentinel
repository format requires, beyond what a YAML linter can see.
"""
from __future__ import annotations

import pathlib
import re
import sys
import uuid

try:
    import yaml
except ImportError:
    print("PyYAML is not installed")
    sys.exit(1)

ROOT = pathlib.Path(__file__).resolve().parents[2]
RULE_DIR = ROOT / "detections" / "sentinel"

REQUIRED = [
    "id", "name", "description", "severity", "status", "requiredDataConnectors",
    "queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold",
    "tactics", "relevantTechniques", "query", "version", "kind",
]
VALID_SEVERITIES = {"Informational", "Low", "Medium", "High"}
VALID_TRIGGER_OPERATORS = {"gt", "lt", "eq", "ne"}
ISO8601_DURATION = re.compile(r"^P(?:\d+D)?(?:T(?:\d+H)?(?:\d+M)?(?:\d+S)?)?$")
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")




def strip_kql_comments(query: str) -> str:
    """Drop // comment lines so an explanatory comment about the RunId filter
    is not mistaken for the filter itself."""
    kept = []
    for line in str(query).splitlines():
        if line.strip().startswith("//"):
            continue
        kept.append(line.split("//")[0] if "//" in line else line)
    return "\n".join(kept)

def check(path: pathlib.Path) -> list[str]:
    problems: list[str] = []
    rel = path.relative_to(ROOT)
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return [f"{rel}: YAML will not parse: {exc}"]

    if not isinstance(doc, dict):
        return [f"{rel}: top level must be a mapping"]

    for field in REQUIRED:
        if field not in doc:
            problems.append(f"{rel}: missing required field '{field}'")

    rule_id = doc.get("id")
    if rule_id is not None:
        try:
            uuid.UUID(str(rule_id))
        except ValueError:
            problems.append(f"{rel}: 'id' must be a GUID, got '{rule_id}'")

    severity = doc.get("severity")
    if severity is not None and severity not in VALID_SEVERITIES:
        problems.append(f"{rel}: severity '{severity}' is not one of {sorted(VALID_SEVERITIES)}")

    if doc.get("kind") != "Scheduled":
        problems.append(f"{rel}: kind must be 'Scheduled', got '{doc.get('kind')}'")

    trigger = doc.get("triggerOperator")
    if trigger is not None and trigger not in VALID_TRIGGER_OPERATORS:
        problems.append(f"{rel}: triggerOperator '{trigger}' is not one of {sorted(VALID_TRIGGER_OPERATORS)}")

    for field in ("queryFrequency", "queryPeriod"):
        value = doc.get(field)
        if value is not None and not ISO8601_DURATION.match(str(value)):
            problems.append(f"{rel}: {field} '{value}' is not an ISO 8601 duration such as PT1H or P7D")

    techniques = doc.get("relevantTechniques") or []
    if not isinstance(techniques, list) or not techniques:
        problems.append(f"{rel}: relevantTechniques must be a non-empty list")
    else:
        for technique in techniques:
            if not TECHNIQUE.match(str(technique)):
                problems.append(f"{rel}: '{technique}' is not a valid ATT&CK technique id")

    query = doc.get("query") or ""
    if not str(query).strip():
        problems.append(f"{rel}: query is empty")
    elif "RunId" in strip_kql_comments(query):
        problems.append(
            f"{rel}: query still filters on RunId. Production rules must not be scoped to one hunt run"
        )

    mappings = doc.get("entityMappings")
    if mappings:
        for mapping in mappings:
            if "entityType" not in mapping or "fieldMappings" not in mapping:
                problems.append(f"{rel}: each entityMapping needs entityType and fieldMappings")

    print(f"  {rel}: {doc.get('name', '(unnamed)')}")
    return problems


def main() -> int:
    if not RULE_DIR.is_dir():
        print("No detections/sentinel directory, nothing to check.")
        return 0

    rules = sorted(list(RULE_DIR.glob("*.yaml")) + list(RULE_DIR.glob("*.yml")))
    if not rules:
        print("No Sentinel rule YAML found in detections/sentinel.")
        return 1

    print("Checking Sentinel analytics rules...")
    problems: list[str] = []
    seen_ids: dict[str, str] = {}
    for rule in rules:
        problems += check(rule)
        try:
            doc = yaml.safe_load(rule.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError:
            continue
        rule_id = str(doc.get("id", ""))
        if rule_id:
            if rule_id in seen_ids:
                problems.append(f"duplicate rule id {rule_id} in {rule.name} and {seen_ids[rule_id]}")
            seen_ids[rule_id] = rule.name

    if problems:
        print("\nSentinel rule check FAILED\n")
        for problem in problems:
            print(f"  {problem}")
        print(f"\n{len(problems)} problem(s).")
        return 1

    print(f"\nSentinel rule check passed: {len(rules)} rule(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
