"""
mapper.py

Evaluates collected AWS evidence against the NIST 800-53 / SOC 2 control
catalog and produces a pass/fail/partial status with supporting rationale
for each control. This is the core "evidence to control" translation layer
that a compliance analyst would otherwise do by hand.
"""

from datetime import datetime, timedelta, timezone

from mappings.control_catalog import CONTROL_CATALOG

STATUS_PASS = "PASS"
STATUS_PARTIAL = "PARTIAL"
STATUS_FAIL = "FAIL"


def check_account_management(evidence: dict) -> dict:
    users = evidence["iam"]["users"]
    stale_cutoff = datetime.now(timezone.utc) - timedelta(days=90)
    stale_users = []
    for u in users:
        if u["last_used"]:
            last_used = datetime.fromisoformat(u["last_used"])
            if last_used.tzinfo is None:
                last_used = last_used.replace(tzinfo=timezone.utc)
            if last_used < stale_cutoff:
                stale_users.append(u["username"])

    if not stale_users:
        return {"status": STATUS_PASS, "rationale": "No stale IAM credentials detected in the last 90 days."}
    return {
        "status": STATUS_PARTIAL,
        "rationale": f"{len(stale_users)} account(s) with credentials unused for 90+ days: {', '.join(stale_users)}.",
    }


def check_access_enforcement(evidence: dict) -> dict:
    findings = evidence["iam"]["wildcard_policy_findings"]
    if not findings:
        return {"status": STATUS_PASS, "rationale": "No wildcard (Action:* / Resource:*) policies detected."}
    return {
        "status": STATUS_FAIL,
        "rationale": f"{len(findings)} policy(ies) grant wildcard permissions: {', '.join(findings)}.",
    }


def check_mfa_enforcement(evidence: dict) -> dict:
    iam = evidence["iam"]
    users_without_mfa = [u["username"] for u in iam["users"] if not u["mfa_enabled"]]
    root_ok = iam["root_mfa_enabled"]

    if root_ok and not users_without_mfa:
        return {"status": STATUS_PASS, "rationale": "Root account and all IAM users have MFA enabled."}
    issues = []
    if not root_ok:
        issues.append("root account MFA is not enabled")
    if users_without_mfa:
        issues.append(f"{len(users_without_mfa)} user(s) without MFA: {', '.join(users_without_mfa)}")
    return {"status": STATUS_FAIL, "rationale": "; ".join(issues) + "."}


def check_event_logging(evidence: dict) -> dict:
    trails = evidence["cloudtrail"]["trails"]
    if not trails:
        return {"status": STATUS_FAIL, "rationale": "No CloudTrail trails configured."}

    multi_region_logging = [t for t in trails if t["is_multi_region"] and t["is_logging"]]
    if multi_region_logging:
        return {
            "status": STATUS_PASS,
            "rationale": f"Multi-region trail active and logging: {multi_region_logging[0]['name']}.",
        }
    return {"status": STATUS_PARTIAL, "rationale": "Trail(s) exist but none are both multi-region and actively logging."}


def check_audit_review(evidence: dict) -> dict:
    high_risk = evidence["cloudtrail"]["high_risk_events"]
    sampled = evidence["cloudtrail"]["recent_events_sampled"]
    if not high_risk:
        return {"status": STATUS_PASS, "rationale": f"No high-risk events found in {sampled} sampled events."}
    return {
        "status": STATUS_PARTIAL,
        "rationale": (
            f"{len(high_risk)} high-risk event(s) in {sampled} sampled events require review: "
            + ", ".join(f"{e['event_name']} by {e['username']}" for e in high_risk)
            + "."
        ),
    }


def check_configuration_settings(evidence: dict) -> dict:
    config = evidence["config"]
    rate = config["compliance_rate"]
    if rate >= 95:
        return {"status": STATUS_PASS, "rationale": f"Config rule compliance rate at {rate}%."}
    if rate >= 80:
        return {
            "status": STATUS_PARTIAL,
            "rationale": (
                f"Config rule compliance rate at {rate}%. "
                f"Non-compliant rules: {', '.join(config['non_compliant_rules'])}."
            ),
        }
    return {
        "status": STATUS_FAIL,
        "rationale": f"Config rule compliance rate at {rate}%, below acceptable threshold.",
    }


def check_system_monitoring(evidence: dict) -> dict:
    gd = evidence["guardduty"]
    if not gd["enabled"]:
        return {"status": STATUS_FAIL, "rationale": "GuardDuty is not enabled."}
    high = gd["findings_by_severity"].get("high", 0)
    if high == 0:
        return {"status": STATUS_PASS, "rationale": "GuardDuty enabled with no open high-severity findings."}
    return {"status": STATUS_PARTIAL, "rationale": f"GuardDuty enabled with {high} open high-severity finding(s)."}


def check_boundary_protection(evidence: dict) -> dict:
    boundary_findings = evidence["guardduty"]["boundary_findings"]
    if not boundary_findings:
        return {"status": STATUS_PASS, "rationale": "No unauthorized-access or reconnaissance findings detected."}
    return {
        "status": STATUS_PARTIAL,
        "rationale": f"{len(boundary_findings)} boundary-related finding(s): {', '.join(boundary_findings)}.",
    }


CHECK_FUNCTIONS = {
    "check_account_management": check_account_management,
    "check_access_enforcement": check_access_enforcement,
    "check_mfa_enforcement": check_mfa_enforcement,
    "check_event_logging": check_event_logging,
    "check_audit_review": check_audit_review,
    "check_configuration_settings": check_configuration_settings,
    "check_system_monitoring": check_system_monitoring,
    "check_boundary_protection": check_boundary_protection,
}


def evaluate_all_controls(evidence: dict) -> list:
    """
    Runs every control in the catalog against collected evidence and
    returns a list of result dicts combining catalog metadata with the
    evaluation outcome.
    """
    results = []
    for entry in CONTROL_CATALOG:
        check_fn = CHECK_FUNCTIONS[entry["check"]]
        outcome = check_fn(evidence)
        results.append({**entry, **outcome})
    return results
