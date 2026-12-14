#!/usr/bin/env python3
"""Validate the Sentinel analytics rule ARM template without deploying it.

Checks that the template parses, has the structure an ARM deployment needs,
declares every analytics rule as a Scheduled rule with the properties Sentinel
requires, and carries no hardcoded tenant, subscription or workspace identifier.
"""
from __future__ import annotations

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
ARM_DIR = ROOT / "detections" / "arm"

RULE_TYPE = "Microsoft.OperationalInsights/workspaces/providers/alertRules"
TABLE_TYPE = "Microsoft.OperationalInsights/workspaces/tables"
VALID_COLUMN_TYPES = {"string", "int", "long", "real", "boolean", "datetime", "guid", "dynamic"}
REQUIRED_RULE_PROPS = ["displayName", "description", "severity", "enabled", "query", "queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold"]
VALID_SEVERITIES = {"Informational", "Low", "Medium", "High"}

GUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
RULE_NAME_GUID = re.compile(r"Microsoft\.SecurityInsights/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
SECRETISH = re.compile(r"(subscriptionId|tenantId|clientSecret|apiKey|password)\s*[\"']?\s*[:=]\s*[\"'][^\"']{8,}", re.IGNORECASE)




def strip_kql_comments(query: str) -> str:
    """Drop // comment lines so an explanatory comment about the RunId filter
    is not mistaken for the filter itself."""
    kept = []
    for line in str(query).splitlines():
        if line.strip().startswith("//"):
            continue
        kept.append(line.split("//")[0] if "//" in line else line)
    return "\n".join(kept)

def validate(path: pathlib.Path) -> list[str]:
    problems: list[str] = []
    raw = path.read_text(encoding="utf-8")
    rel = path.relative_to(ROOT)

    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        return [f"{rel}: invalid JSON at line {exc.lineno} column {exc.colno}: {exc.msg}"]

    for key in ("$schema", "contentVersion", "resources"):
        if key not in doc:
            problems.append(f"{rel}: missing top level key '{key}'")

    schema = doc.get("$schema", "")
    if "deploymentTemplate.json" not in schema:
        problems.append(f"{rel}: $schema does not look like an ARM deployment template schema")

    # Hardcoded identifiers. A GUID in the template is almost always a real
    # tenant, subscription or workspace id that should be a parameter. The one
    # legitimate exception is an analytics rule's own id, which forms part of
    # its resource name as Microsoft.SecurityInsights/<guid> and must be stable
    # so that redeploying updates the rule instead of creating a duplicate.
    for lineno, line in enumerate(raw.splitlines(), 1):
        if not GUID.search(line):
            continue
        if RULE_NAME_GUID.search(line):
            continue
        problems.append(f"{rel}:{lineno}: hardcoded GUID. Use a template parameter instead")
        if SECRETISH.search(line):
            problems.append(f"{rel}:{lineno}: looks like a hardcoded credential or identifier")

    params = doc.get("parameters", {})
    for expected in ("workspaceName",):
        if expected not in params:
            problems.append(f"{rel}: expected a '{expected}' parameter so the template is portable")

    resources = doc.get("resources", [])
    if not isinstance(resources, list) or not resources:
        problems.append(f"{rel}: 'resources' must be a non-empty array")
        return problems

    rules = [r for r in resources if r.get("type") == RULE_TYPE]
    if not rules:
        problems.append(f"{rel}: no resources of type {RULE_TYPE}")

    # Custom tables: Log Analytics requires a _CL suffix and a TimeGenerated
    # column, and a rule that reads a table must be ordered after it.
    tables = [r for r in resources if r.get("type") == TABLE_TYPE]
    table_names = set()
    for table in tables:
        label = table.get("name", "<unnamed>")
        schema = table.get("properties", {}).get("schema", {})
        tname = schema.get("name", "")
        table_names.add(tname)
        if not tname.endswith("_CL"):
            problems.append(f"{rel}: table {label}: custom table names must end in _CL, got '{tname}'")
        columns = schema.get("columns", [])
        if not columns:
            problems.append(f"{rel}: table {label}: schema has no columns")
        colnames = {c.get("name") for c in columns}
        if "TimeGenerated" not in colnames:
            problems.append(f"{rel}: table {label}: every custom table needs a TimeGenerated column")
        for column in columns:
            ctype = column.get("type")
            if ctype not in VALID_COLUMN_TYPES:
                problems.append(
                    f"{rel}: table {label}: column {column.get('name')} has type "
                    f"'{ctype}', not one of {sorted(VALID_COLUMN_TYPES)}"
                )

    seen_names = set()
    for index, rule in enumerate(rules):
        label = rule.get("name", f"resource[{index}]")
        props = rule.get("properties", {})

        if rule.get("kind") != "Scheduled":
            problems.append(f"{rel}: {label}: kind must be 'Scheduled'")
        if "apiVersion" not in rule:
            problems.append(f"{rel}: {label}: missing apiVersion")

        for prop in REQUIRED_RULE_PROPS:
            if prop not in props:
                problems.append(f"{rel}: {label}: missing properties.{prop}")

        severity = props.get("severity")
        if severity is not None and severity not in VALID_SEVERITIES:
            problems.append(f"{rel}: {label}: severity '{severity}' is not one of {sorted(VALID_SEVERITIES)}")

        display = props.get("displayName")
        if display:
            if display in seen_names:
                problems.append(f"{rel}: duplicate displayName '{display}'")
            seen_names.add(display)

        # Every table the query reads should be declared as a dependency, unless
        # it is a built-in table that this template does not create.
        declared = " ".join(rule.get("dependsOn", []))
        query_text = str(props.get("query", ""))
        for tname in sorted(table_names):
            if tname in query_text and tname not in declared:
                problems.append(
                    f"{rel}: {label}: query reads {tname} but does not list it in dependsOn"
                )

        query = props.get("query", "")
        if isinstance(query, str) and query.strip():
            if "RunId" in strip_kql_comments(query):
                problems.append(
                    f"{rel}: {label}: query still filters on RunId. "
                    f"Production rules must not be scoped to one hunt run"
                )
        else:
            problems.append(f"{rel}: {label}: query is empty")

    print(f"  {rel}: {len(tables)} custom table(s), {len(rules)} analytics rule(s), {len(params)} parameter(s)")
    return problems


def main() -> int:
    if not ARM_DIR.is_dir():
        print(f"No {ARM_DIR.relative_to(ROOT)} directory, nothing to validate.")
        return 0

    templates = sorted(ARM_DIR.glob("*.json"))
    if not templates:
        print(f"No ARM templates found in {ARM_DIR.relative_to(ROOT)}.")
        return 1

    print("Validating ARM templates...")
    problems: list[str] = []
    for template in templates:
        problems += validate(template)

    if problems:
        print("\nARM validation FAILED\n")
        for problem in problems:
            print(f"  {problem}")
        print(f"\n{len(problems)} problem(s).")
        return 1

    print("\nARM validation passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
