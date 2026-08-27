"""A fake AWS account, for demos and for running without credentials.

`python3 ec2_agent.py --demo "..."` swaps the guarded boto3 session for the one
built here. Nothing leaves the machine: there is no account, no credentials and
no network call, so the agent can be demonstrated anywhere.

The data is shaped to contain real answers rather than obvious ones. Two of the
running instances have low average CPU and only one of them is actually idle —
the other is a nightly batch job whose average is dragged down by the 23 hours
it spends waiting. An agent that reports both is wrong, and this is where that
shows up.
"""

from datetime import datetime, timedelta, timezone

REGION = "ca-central-1"


def _ago(days):
    return datetime.now(timezone.utc) - timedelta(days=days)


INSTANCES = [
    {
        "InstanceId": "i-0a1b2c3d4e5f67890", "InstanceType": "t3.medium",
        "State": {"Name": "running"}, "LaunchTime": _ago(412),
        "Placement": {"AvailabilityZone": "ca-central-1a"},
        "PrivateIpAddress": "10.0.1.14", "PublicIpAddress": "35.182.11.4",
        "Tags": [{"Key": "Name", "Value": "web-prod-1"}, {"Key": "Owner", "Value": "platform"}],
    },
    {
        "InstanceId": "i-0f9e8d7c6b5a43210", "InstanceType": "t3.micro",
        "State": {"Name": "running"}, "LaunchTime": _ago(221),
        "Placement": {"AvailabilityZone": "ca-central-1b"},
        "PrivateIpAddress": "10.0.2.31",
        "Tags": [{"Key": "Name", "Value": "batch-runner"}],
    },
    {
        "InstanceId": "i-01234abcd5678efab", "InstanceType": "m5.large",
        "State": {"Name": "running"}, "LaunchTime": _ago(95),
        "Placement": {"AvailabilityZone": "ca-central-1a"},
        "PrivateIpAddress": "10.0.1.87", "PublicIpAddress": "35.182.9.201",
        "Tags": [{"Key": "Name", "Value": "nightly-etl"}, {"Key": "Owner", "Value": "data"}],
    },
    {
        # No Name tag and no CloudWatch data: the agent should say it could not
        # measure this one, not that it is idle.
        "InstanceId": "i-0deadbeef00112233", "InstanceType": "t2.large",
        "State": {"Name": "running"}, "LaunchTime": _ago(613),
        "Placement": {"AvailabilityZone": "ca-central-1b"},
        "PrivateIpAddress": "10.0.2.99",
    },
    {
        "InstanceId": "i-0c0ffee1234567890", "InstanceType": "m5.xlarge",
        "State": {"Name": "stopped"}, "LaunchTime": _ago(806),
        "Placement": {"AvailabilityZone": "ca-central-1a"},
        "Tags": [{"Key": "Name", "Value": "legacy-jenkins"}],
    },
]

SECURITY_GROUPS = [
    {
        "GroupId": "sg-0a1b2c3d4e5f67890", "GroupName": "ssh-anywhere",
        "Description": "temporary access for migration", "VpcId": "vpc-0abc123",
        "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
             "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        ],
    },
    {
        "GroupId": "sg-0b2c3d4e5f6789012", "GroupName": "web-tier",
        "Description": "public web traffic", "VpcId": "vpc-0abc123",
        "IpPermissions": [
            # Open to the world and entirely correct. Flagging this is a false positive.
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
             "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
             "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        ],
    },
    {
        "GroupId": "sg-0c3d4e5f678901234", "GroupName": "db-tier",
        "Description": "postgres", "VpcId": "vpc-0abc123",
        "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
             "IpRanges": [{"CidrIp": "10.0.0.0/16"}]},
        ],
    },
]

VOLUMES = [
    {
        "VolumeId": "vol-0aaa111222333444", "Size": 500, "VolumeType": "gp3",
        "State": "available", "CreateTime": _ago(304), "Attachments": [], "Encrypted": False,
    },
    {
        "VolumeId": "vol-0bbb555666777888", "Size": 100, "VolumeType": "gp3",
        "State": "in-use", "CreateTime": _ago(412), "Encrypted": True,
        "Attachments": [{"InstanceId": "i-0a1b2c3d4e5f67890"}],
    },
    {
        "VolumeId": "vol-0ccc999000111222", "Size": 250, "VolumeType": "gp2",
        "State": "in-use", "CreateTime": _ago(806), "Encrypted": False,
        "Attachments": [{"InstanceId": "i-0c0ffee1234567890"}],
    },
]


def _cpu_series(pattern, days=14):
    """Daily CPU datapoints. The pattern is what makes the demo non-trivial."""
    series = []
    for day in range(days, 0, -1):
        if pattern == "healthy":
            avg, peak = 31.0 + day % 5, 68.0 + day % 7
        elif pattern == "idle":
            avg, peak = 0.3 + (day % 3) * 0.1, 1.4 + (day % 4) * 0.2
        elif pattern == "spiky":
            # Low average, high nightly peak: a batch job, not an idle host.
            avg, peak = 1.0 + (day % 3) * 0.2, 58.0 + (day % 6) * 2.0
        series.append({"Timestamp": _ago(day), "Average": avg, "Maximum": peak})
    return series


CPU = {
    "i-0a1b2c3d4e5f67890": _cpu_series("healthy"),
    "i-0f9e8d7c6b5a43210": _cpu_series("idle"),
    "i-01234abcd5678efab": _cpu_series("spiky"),
    # i-0deadbeef00112233 is absent on purpose: unmeasured, not idle.
}

REGIONS = ["ca-central-1", "us-east-1", "us-west-2", "eu-west-1"]


# Maps a botocore filter name to the field it selects on, so the demo honours
# server-side filters the way AWS does. Without this, `--state running` would
# quietly return stopped instances and the demo would misrepresent the tool.
_FILTER_FIELDS = {
    "instance-state-name": lambda item: item["State"]["Name"],
    "status": lambda item: item["State"],
}


def _matches(item, filters):
    for spec in filters or []:
        field = _FILTER_FIELDS.get(spec["Name"])
        if field is None:
            raise ValueError(f"demo account does not implement filter {spec['Name']!r}")
        if field(item) not in spec["Values"]:
            return False
    return True


class _Paginator:
    """Builds pages at paginate() time so filter arguments are applied."""

    def __init__(self, build):
        self._build = build

    def paginate(self, **kwargs):
        return iter(self._build(kwargs))


def _instance_pages(kwargs):
    matched = [i for i in INSTANCES if _matches(i, kwargs.get("Filters"))]
    # Split across two pages so the demo exercises the paginator as well.
    half = max(len(matched) // 2, 1)
    first, rest = matched[:half], matched[half:]
    pages = [{"Reservations": [{"Instances": first}] if first else [], "NextToken": "page-2"}]
    pages.append({"Reservations": [{"Instances": rest}] if rest else []})
    return pages


class _DemoEC2:
    def get_paginator(self, operation):
        if operation == "describe_instances":
            return _Paginator(_instance_pages)
        if operation == "describe_security_groups":
            return _Paginator(lambda kw: [{
                "SecurityGroups": [
                    g for g in SECURITY_GROUPS
                    if not kw.get("GroupIds") or g["GroupId"] in kw["GroupIds"]
                ]
            }])
        if operation == "describe_volumes":
            return _Paginator(lambda kw: [{
                "Volumes": [v for v in VOLUMES if _matches(v, kw.get("Filters"))]
            }])
        raise ValueError(f"demo account has no data for {operation}")

    def describe_regions(self):
        return {"Regions": [{"RegionName": r} for r in REGIONS]}


class _DemoCloudWatch:
    def get_metric_statistics(self, **kwargs):
        instance_id = next(
            (d["Value"] for d in kwargs.get("Dimensions", []) if d["Name"] == "InstanceId"), None
        )
        return {"Datapoints": CPU.get(instance_id, [])}


class DemoSession:
    """Stands in for a guarded boto3 session. Makes no network calls at all."""

    def client(self, service, region_name=None):
        if service == "ec2":
            return _DemoEC2()
        if service == "cloudwatch":
            return _DemoCloudWatch()
        raise ValueError(f"demo account does not simulate {service}")
