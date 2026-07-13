"""
cloudtrail_collector.py

Collects CloudTrail evidence needed for AU-2 and AU-6 control checks.
"""

import json
import os
from datetime import datetime, timedelta, timezone

FIXTURE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "sample_data", "cloudtrail_sample.json"
)

HIGH_RISK_EVENTS = {
    "DeleteTrail",
    "StopLogging",
    "DeleteBucket",
    "PutBucketPolicy",
    "DeleteAccessKey",
    "CreateAccessKey",
    "AttachUserPolicy",
    "ConsoleLogin",
}


def collect(mode: str = "demo") -> dict:
    if mode == "live":
        return _collect_live()
    return _collect_demo()


def _collect_demo() -> dict:
    with open(FIXTURE_PATH, "r") as f:
        return json.load(f)


def _collect_live() -> dict:
    import boto3

    client = boto3.client("cloudtrail")

    trails = client.describe_trails()["trailList"]
    trail_status = []
    for trail in trails:
        status = client.get_trail_status(Name=trail["Name"])
        trail_status.append(
            {
                "name": trail["Name"],
                "is_multi_region": trail.get("IsMultiRegionTrail", False),
                "is_logging": status.get("IsLogging", False),
            }
        )

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)
    events = []
    paginator = client.get_paginator("lookup_events")
    for page in paginator.paginate(
        StartTime=start_time, EndTime=end_time, MaxResults=50
    ):
        for event in page["Events"]:
            events.append(
                {
                    "event_name": event.get("EventName"),
                    "event_time": event.get("EventTime").isoformat(),
                    "username": event.get("Username", "unknown"),
                }
            )
        break  # keep the live sample bounded to one page for demo purposes

    high_risk_hits = [e for e in events if e["event_name"] in HIGH_RISK_EVENTS]

    return {
        "trails": trail_status,
        "recent_events_sampled": len(events),
        "high_risk_events": high_risk_hits,
    }
