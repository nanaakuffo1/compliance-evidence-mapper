"""
control_catalog.py

Curated mapping of common NIST 800-53 Rev. 5 controls and SOC 2 Trust Services
Criteria to the AWS evidence sources that can demonstrate them. This catalog is
intentionally scoped to controls that are directly observable through AWS API
evidence (IAM, CloudTrail, GuardDuty, Config) rather than the full 800-53
catalog, which includes many controls (policy, personnel, physical) that are
not API-observable.

Each entry defines:
  - control_id: NIST 800-53 Rev. 5 control identifier
  - title: short control name
  - soc2_criteria: mapped SOC 2 Trust Services Criteria reference(s)
  - evidence_source: which collector produces the evidence
  - check: name of the evaluation function in mapper.py that scores this control
"""

CONTROL_CATALOG = [
    {
        "control_id": "AC-2",
        "title": "Account Management",
        "soc2_criteria": ["CC6.1", "CC6.2"],
        "evidence_source": "iam",
        "check": "check_account_management",
        "description": (
            "Verifies that IAM users and roles follow least-privilege "
            "provisioning and that stale or unused credentials are identified."
        ),
    },
    {
        "control_id": "AC-3",
        "title": "Access Enforcement",
        "soc2_criteria": ["CC6.1"],
        "evidence_source": "iam",
        "check": "check_access_enforcement",
        "description": (
            "Verifies IAM policies do not grant overly broad ('*') "
            "permissions on sensitive actions or resources."
        ),
    },
    {
        "control_id": "AU-2",
        "title": "Event Logging",
        "soc2_criteria": ["CC7.2"],
        "evidence_source": "cloudtrail",
        "check": "check_event_logging",
        "description": (
            "Verifies CloudTrail is enabled, multi-region, and capturing "
            "management events across the account."
        ),
    },
    {
        "control_id": "AU-6",
        "title": "Audit Record Review, Analysis, and Reporting",
        "soc2_criteria": ["CC7.2", "CC7.3"],
        "evidence_source": "cloudtrail",
        "check": "check_audit_review",
        "description": (
            "Verifies evidence of review activity by sampling recent "
            "CloudTrail events for anomalous or high-risk API calls."
        ),
    },
    {
        "control_id": "CM-6",
        "title": "Configuration Settings",
        "soc2_criteria": ["CC7.1", "CC8.1"],
        "evidence_source": "config",
        "check": "check_configuration_settings",
        "description": (
            "Verifies AWS Config rules are active and evaluates the "
            "current compliance rate across monitored resources."
        ),
    },
    {
        "control_id": "IA-2",
        "title": "Identification and Authentication",
        "soc2_criteria": ["CC6.1", "CC6.6"],
        "evidence_source": "iam",
        "check": "check_mfa_enforcement",
        "description": (
            "Verifies MFA is enforced for privileged IAM users and the "
            "root account."
        ),
    },
    {
        "control_id": "SI-4",
        "title": "System Monitoring",
        "soc2_criteria": ["CC7.1", "CC7.2"],
        "evidence_source": "guardduty",
        "check": "check_system_monitoring",
        "description": (
            "Verifies GuardDuty is enabled and reports on open findings "
            "by severity."
        ),
    },
    {
        "control_id": "SC-7",
        "title": "Boundary Protection",
        "soc2_criteria": ["CC6.6", "CC6.7"],
        "evidence_source": "guardduty",
        "check": "check_boundary_protection",
        "description": (
            "Verifies GuardDuty findings related to network boundary "
            "and unauthorized access attempts."
        ),
    },
]


def get_control(control_id: str) -> dict | None:
    """Return a single control entry by its NIST control ID."""
    for entry in CONTROL_CATALOG:
        if entry["control_id"] == control_id:
            return entry
    return None
