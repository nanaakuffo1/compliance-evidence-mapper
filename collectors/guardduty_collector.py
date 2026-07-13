"""
guardduty_collector.py

Collects GuardDuty evidence needed for SI-4 and SC-7 control checks.
"""

import json
import os

FIXTURE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "sample_data", "guardduty_sample.json"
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

    client = boto3.client("guardduty")
    detectors = client.list_detectors()["DetectorIds"]

    if not detectors:
        return {"enabled": False, "findings_by_severity": {}, "boundary_findings": []}

    detector_id = detectors[0]
    finding_ids = client.list_findings(DetectorId=detector_id)["FindingIds"]

    findings_by_severity = {"low": 0, "medium": 0, "high": 0}
    boundary_findings = []

    if finding_ids:
        details = client.get_findings(DetectorId=detector_id, FindingIds=finding_ids)
        for finding in details["Findings"]:
            severity = finding.get("Severity", 0)
            finding_type = finding.get("Type", "")
            if severity >= 7:
                findings_by_severity["high"] += 1
            elif severity >= 4:
                findings_by_severity["medium"] += 1
            else:
                findings_by_severity["low"] += 1

            if "UnauthorizedAccess" in finding_type or "Recon" in finding_type:
                boundary_findings.append(finding_type)

    return {
        "enabled": True,
        "findings_by_severity": findings_by_severity,
        "boundary_findings": boundary_findings,
    }
