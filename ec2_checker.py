"""EC2 inventory reporter.

Lists every EC2 instance in a region, prints a summary, and writes a JSON
report suitable for audit or diffing between runs.

Usage:
    python3 ec2_checker.py                      # defaults to ca-central-1
    python3 ec2_checker.py --region us-east-1
    python3 ec2_checker.py --state running stopped
    python3 ec2_checker.py --output inventory.json
"""

import argparse
import json
import sys
from datetime import datetime, timezone

import boto3
from botocore.exceptions import BotoCoreError, ClientError

DEFAULT_REGION = "ca-central-1"

# States that usually warrant a second look in a cost or hygiene review.
NOTEWORTHY_STATES = {"stopped", "stopping", "shutting-down", "terminated"}


def collect_instances(region, states=None, session=None):
    """Return every instance in `region`, following pagination.

    describe_instances is paginated. Reading response['Reservations'] from a
    single call silently truncates the result once an account has enough
    instances to spill past one page — which is exactly when an inventory
    report stops being trustworthy. The paginator removes that failure mode.

    Pass `session` to use a specific boto3 Session; omit it for the default.
    """
    # `session` lets a caller supply a pre-configured session — ec2_agent.py
    # passes one carrying a read-only guard. Defaults to boto3's own session so
    # existing callers are unaffected.
    ec2 = (session or boto3).client("ec2", region_name=region)

    filters = []
    if states:
        filters.append({"Name": "instance-state-name", "Values": list(states)})

    instances = []
    paginator = ec2.get_paginator("describe_instances")

    for page in paginator.paginate(Filters=filters):
        for reservation in page["Reservations"]:
            for inst in reservation["Instances"]:
                name = next(
                    (t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"),
                    None,
                )
                instances.append(
                    {
                        "instance_id": inst["InstanceId"],
                        "name": name,
                        "instance_type": inst["InstanceType"],
                        "state": inst["State"]["Name"],
                        "availability_zone": inst.get("Placement", {}).get("AvailabilityZone"),
                        "private_ip": inst.get("PrivateIpAddress"),
                        "public_ip": inst.get("PublicIpAddress"),
                        "region": region,
                        "launch_time": inst["LaunchTime"].isoformat(),
                    }
                )

    # Newest first — the instance someone just launched is usually the one in question.
    instances.sort(key=lambda i: i["launch_time"], reverse=True)
    return instances


def summarise(instances):
    """Counts by state and by type, for the report header."""
    by_state, by_type = {}, {}
    for i in instances:
        by_state[i["state"]] = by_state.get(i["state"], 0) + 1
        by_type[i["instance_type"]] = by_type.get(i["instance_type"], 0) + 1
    return by_state, by_type


def main():
    parser = argparse.ArgumentParser(description="Inventory EC2 instances in a region.")
    parser.add_argument("--region", default=DEFAULT_REGION, help=f"AWS region (default: {DEFAULT_REGION})")
    parser.add_argument("--state", nargs="+", metavar="STATE", help="filter by instance state, e.g. running stopped")
    parser.add_argument("--output", default="ec2_report.json", help="path for the JSON report")
    args = parser.parse_args()

    try:
        instances = collect_instances(args.region, args.state)
    except (BotoCoreError, ClientError) as exc:
        # Credentials, permissions and bad regions all land here. Fail with a
        # readable message and a non-zero exit so this is safe to run in CI.
        print(f"AWS call failed: {exc}", file=sys.stderr)
        return 1

    if not instances:
        print(f"No EC2 instances found in {args.region}.")
    else:
        width = max(len(i["instance_id"]) for i in instances)
        for i in instances:
            label = f" ({i['name']})" if i["name"] else ""
            flag = "  <-- review" if i["state"] in NOTEWORTHY_STATES else ""
            print(f"{i['instance_id']:<{width}}  {i['instance_type']:<12} {i['state']:<14}{label}{flag}")

    by_state, by_type = summarise(instances)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "region": args.region,
        "total_instances": len(instances),
        "by_state": by_state,
        "by_type": by_type,
        "instances": instances,
    }

    with open(args.output, "w") as fh:
        json.dump(report, fh, indent=2)

    print(f"\n{len(instances)} instance(s) in {args.region}")
    if by_state:
        print("  " + ",  ".join(f"{state}: {n}" for state, n in sorted(by_state.items())))
    print(f"Report written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
