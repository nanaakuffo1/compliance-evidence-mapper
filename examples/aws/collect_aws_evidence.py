#!/usr/bin/env python3
"""
Read-only AWS evidence collector for GRC review.

Collects identity, logging, threat detection, and storage evidence.
Writes one JSON evidence file plus a SHA-256 manifest.

Example:
  python3 collect_aws_evidence.py --profile audit-readonly --region us-east-1

Use a read-only role such as SecurityAuditor. Do not run with admin keys.
"""

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.exceptions import ClientError


def safe(call, default=None):
    """Run a read-only AWS call and record API errors as evidence gaps."""
    try:
        return call()
    except ClientError as exc:
        return {"error": exc.response["Error"]["Code"], "message": exc.response["Error"]["Message"]}
    except Exception as exc:  # keep the collector running across services
        return {"error": type(exc).__name__, "message": str(exc)}


def collect_iam(session):
    iam = session.client("iam")
    users = []
    paginator = iam.get_paginator("list_users")

    for page in paginator.paginate():
        for user in page["Users"]:
            name = user["UserName"]
            mfa = safe(lambda: iam.list_mfa_devices(UserName=name), {})
            keys = safe(lambda: iam.list_access_keys(UserName=name), {})
            users.append(
                {
                    "user_name": name,
                    "created_at": user["CreateDate"].isoformat(),
                    "password_last_used": user.get("PasswordLastUsed").isoformat()
                    if user.get("PasswordLastUsed")
                    else None,
                    "mfa_device_count": len(mfa.get("MFADevices", [])),
                    "access_keys": [
                        {
                            "key_id_suffix": key["AccessKeyId"][-4:],
                            "status": key["Status"],
                            "created_at": key["CreateDate"].isoformat(),
                        }
                        for key in keys.get("AccessKeyMetadata", [])
                    ],
                }
            )

    return {
        "account_summary": safe(lambda: iam.get_account_summary().get("SummaryMap", {})),
        "password_policy": safe(lambda: iam.get_account_password_policy().get("PasswordPolicy", {})),
        "users": users,
        "controls": ["SOC 2 CC6.1", "SOC 2 CC6.2", "NIST AC-2", "NIST IA-2", "NIST IA-5"],
    }


def collect_cloudtrail(session):
    client = session.client("cloudtrail")
    trails = safe(lambda: client.describe_trails(includeShadowTrails=False).get("trailList", []), [])
    evidence = []

    for trail in trails if isinstance(trails, list) else []:
        status = safe(lambda: client.get_trail_status(Name=trail["TrailARN"]), {})
        evidence.append(
            {
                "name": trail.get("Name"),
                "home_region": trail.get("HomeRegion"),
                "is_multi_region": trail.get("IsMultiRegionTrail"),
                "log_file_validation": trail.get("LogFileValidationEnabled"),
                "kms_key_configured": bool(trail.get("KmsKeyId")),
                "is_logging": status.get("IsLogging"),
                "latest_delivery_time": status.get("LatestDeliveryTime").isoformat()
                if status.get("LatestDeliveryTime")
                else None,
            }
        )

    return {"trails": evidence, "controls": ["SOC 2 CC7.2", "NIST AU-2", "NIST AU-6", "NIST AU-9"]}


def collect_guardduty(session):
    client = session.client("guardduty")
    detectors = safe(lambda: client.list_detectors().get("DetectorIds", []), [])
    evidence = []

    for detector_id in detectors if isinstance(detectors, list) else []:
        detail = safe(lambda: client.get_detector(DetectorId=detector_id), {})
        evidence.append(
            {
                "detector_id_suffix": detector_id[-6:],
                "status": detail.get("Status"),
                "finding_publishing_frequency": detail.get("FindingPublishingFrequency"),
                "data_sources": detail.get("DataSources", {}),
            }
        )

    return {"detectors": evidence, "controls": ["SOC 2 CC7.2", "NIST SI-4", "NIST IR-4"]}


def collect_s3(session):
    client = session.client("s3")
    buckets = safe(lambda: client.list_buckets().get("Buckets", []), [])
    evidence = []

    for bucket in buckets if isinstance(buckets, list) else []:
        name = bucket["Name"]
        public_block = safe(
            lambda: client.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
        )
        encryption = safe(
            lambda: client.get_bucket_encryption(Bucket=name)
            .get("ServerSideEncryptionConfiguration", {})
            .get("Rules", [])
        )
        versioning = safe(lambda: client.get_bucket_versioning(Bucket=name), {})

        evidence.append(
            {
                "bucket": name,
                "public_access_block": public_block,
                "encryption_rules": encryption,
                "versioning_status": versioning.get("Status"),
                "mfa_delete": versioning.get("MFADelete"),
            }
        )

    return {"buckets": evidence, "controls": ["SOC 2 CC6.1", "NIST SC-7", "NIST SC-28", "NIST CP-6"]}


def main():
    parser = argparse.ArgumentParser(description="Collect read-only AWS GRC evidence.")
    parser.add_argument("--profile", help="AWS CLI profile with read-only access")
    parser.add_argument("--region", default="us-east-1", help="Primary AWS region")
    parser.add_argument("--output-dir", default="evidence", help="Output directory")
    args = parser.parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    sts = session.client("sts")
    identity = sts.get_caller_identity()

    evidence = {
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "account_id": identity["Account"],
        "collector_arn": identity["Arn"],
        "region": args.region,
        "iam": collect_iam(session),
        "cloudtrail": collect_cloudtrail(session),
        "guardduty": collect_guardduty(session),
        "s3": collect_s3(session),
    }

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    evidence_path = output_dir / f"aws-evidence-{stamp}.json"
    payload = json.dumps(evidence, indent=2, default=str)
    evidence_path.write_text(payload, encoding="utf-8")

    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    manifest_path = output_dir / f"aws-evidence-{stamp}.sha256"
    manifest_path.write_text(f"{digest}  {evidence_path.name}\n", encoding="utf-8")

    print(f"Evidence: {evidence_path}")
    print(f"Manifest: {manifest_path}")
    print(f"SHA-256: {digest}")


if __name__ == "__main__":
    main()
