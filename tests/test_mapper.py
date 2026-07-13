"""
test_mapper.py

Basic unit tests for the control evaluation logic. Run with:
    python -m pytest tests/
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mapper import (
    check_account_management,
    check_access_enforcement,
    check_mfa_enforcement,
    check_event_logging,
    check_configuration_settings,
    STATUS_PASS,
    STATUS_PARTIAL,
    STATUS_FAIL,
)


def test_account_management_no_stale_users():
    evidence = {"iam": {"users": [{"username": "a", "last_used": None}]}}
    result = check_account_management(evidence)
    assert result["status"] == STATUS_PASS


def test_account_management_flags_stale_user():
    evidence = {
        "iam": {
            "users": [
                {"username": "old-user", "last_used": "2020-01-01T00:00:00"}
            ]
        }
    }
    result = check_account_management(evidence)
    assert result["status"] == STATUS_PARTIAL
    assert "old-user" in result["rationale"]


def test_access_enforcement_no_wildcards():
    evidence = {"iam": {"wildcard_policy_findings": []}}
    result = check_access_enforcement(evidence)
    assert result["status"] == STATUS_PASS


def test_access_enforcement_flags_wildcards():
    evidence = {"iam": {"wildcard_policy_findings": ["bad-policy"]}}
    result = check_access_enforcement(evidence)
    assert result["status"] == STATUS_FAIL


def test_mfa_enforcement_all_enabled():
    evidence = {
        "iam": {
            "root_mfa_enabled": True,
            "users": [{"username": "a", "mfa_enabled": True}],
        }
    }
    result = check_mfa_enforcement(evidence)
    assert result["status"] == STATUS_PASS


def test_mfa_enforcement_missing_root_mfa():
    evidence = {
        "iam": {
            "root_mfa_enabled": False,
            "users": [{"username": "a", "mfa_enabled": True}],
        }
    }
    result = check_mfa_enforcement(evidence)
    assert result["status"] == STATUS_FAIL


def test_event_logging_multi_region_active():
    evidence = {
        "cloudtrail": {
            "trails": [{"name": "t1", "is_multi_region": True, "is_logging": True}]
        }
    }
    result = check_event_logging(evidence)
    assert result["status"] == STATUS_PASS


def test_event_logging_no_trails():
    evidence = {"cloudtrail": {"trails": []}}
    result = check_event_logging(evidence)
    assert result["status"] == STATUS_FAIL


def test_configuration_settings_high_compliance():
    evidence = {"config": {"compliance_rate": 97.0, "non_compliant_rules": []}}
    result = check_configuration_settings(evidence)
    assert result["status"] == STATUS_PASS


def test_configuration_settings_low_compliance():
    evidence = {"config": {"compliance_rate": 50.0, "non_compliant_rules": ["r1"]}}
    result = check_configuration_settings(evidence)
    assert result["status"] == STATUS_FAIL
