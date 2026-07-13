"""
iam_collector.py

Collects IAM evidence needed for AC-2, AC-3, and IA-2 control checks.
In live mode, calls AWS IAM APIs via boto3. In demo mode, loads bundled
fixture data so the tool runs end-to-end without AWS credentials.
"""

import json
import os

FIXTURE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "sample_data", "iam_sample.json"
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

    client = boto3.client("iam")
    users = []
    paginator = client.get_paginator("list_users")
    for page in paginator.paginate():
        for user in page["Users"]:
            username = user["UserName"]
            access_keys = client.list_access_keys(UserName=username)["AccessKeyMetadata"]
            mfa_devices = client.list_mfa_devices(UserName=username)["MFADevices"]
            attached_policies = client.list_attached_user_policies(UserName=username)[
                "AttachedPolicies"
            ]
            last_used = None
            if access_keys:
                key_id = access_keys[0]["AccessKeyId"]
                last_used_resp = client.get_access_key_last_used(AccessKeyId=key_id)
                last_used = last_used_resp.get("AccessKeyLastUsed", {}).get("LastUsedDate")

            users.append(
                {
                    "username": username,
                    "created": user["CreateDate"].isoformat(),
                    "access_key_count": len(access_keys),
                    "mfa_enabled": len(mfa_devices) > 0,
                    "attached_policies": [p["PolicyName"] for p in attached_policies],
                    "last_used": last_used.isoformat() if last_used else None,
                }
            )

    # Root account MFA check
    summary = client.get_account_summary()["SummaryMap"]
    root_mfa_enabled = summary.get("AccountMFAEnabled", 0) == 1

    # Sample wildcard policy scan across attached managed policies
    wildcard_findings = []
    policies = client.list_policies(Scope="Local")["Policies"]
    for policy in policies:
        version = client.get_policy_version(
            PolicyArn=policy["Arn"], VersionId=policy["DefaultVersionId"]
        )["PolicyVersion"]
        doc = version["Document"]
        statements = doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            action = stmt.get("Action", [])
            resource = stmt.get("Resource", [])
            if stmt.get("Effect") == "Allow" and (
                action == "*" or "*" in (action if isinstance(action, list) else [action])
            ) and (
                resource == "*" or "*" in (resource if isinstance(resource, list) else [resource])
            ):
                wildcard_findings.append(policy["PolicyName"])

    return {
        "users": users,
        "root_mfa_enabled": root_mfa_enabled,
        "wildcard_policy_findings": wildcard_findings,
    }
