"""
config_collector.py

Collects AWS Config evidence needed for the CM-6 control check.
"""

import json
import os

FIXTURE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "sample_data", "config_sample.json"
)


def collect(mode: str = "demo") -> dict:
    if mode == "live":
        return _collect_live()
    return _collect_demo()


def _collect_demo() -> dict:
    with open(FIXTURE_PATH, "r") as f:
        return json.load(f)


def _collect_live() -> dict:
    import boto3

    client = boto3.client("config")
    rules = client.describe_config_rules()["ConfigRules"]

    compliant = 0
    non_compliant = 0
    non_compliant_rules = []

    for rule in rules:
        rule_name = rule["ConfigRuleName"]
        try:
            compliance = client.describe_compliance_by_config_rule(
                ConfigRuleNames=[rule_name]
            )["ComplianceByConfigRules"]
            for c in compliance:
                status = c.get("Compliance", {}).get("ComplianceType")
                if status == "COMPLIANT":
                    compliant += 1
                elif status == "NON_COMPLIANT":
                    non_compliant += 1
                    non_compliant_rules.append(rule_name)
        except Exception:
            continue

    total = compliant + non_compliant
    compliance_rate = round((compliant / total) * 100, 1) if total else 0.0

    return {
        "rules_evaluated": total,
        "compliance_rate": compliance_rate,
        "non_compliant_rules": non_compliant_rules,
    }
