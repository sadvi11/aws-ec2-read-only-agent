"""A read-only AWS investigator agent.

Wraps the same AWS reads `ec2_checker.py` performs in a Claude tool-use loop, so
questions can be asked in English instead of encoded as flags:

    python3 ec2_agent.py "which instances have been idle for two weeks?"
    python3 ec2_agent.py --audit --output findings.json

The agent cannot change anything in the account. That is enforced by an
allowlist on the botocore client (see ReadOnlyGuard), not by asking the model
nicely in a system prompt.
"""

import argparse
import functools
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone

import boto3
from botocore.exceptions import BotoCoreError, ClientError

import ec2_checker

DEFAULT_REGION = "ca-central-1"
DEFAULT_MODEL = "claude-opus-5"

# Every AWS API call this agent is permitted to make. The list is exhaustive and
# every entry is a read. Adding a mutating operation here is the only way to give
# the agent write access, which makes that a reviewable one-line diff.
ALLOWED_OPERATIONS = frozenset(
    {
        "DescribeInstances",
        "DescribeSecurityGroups",
        "DescribeVolumes",
        "DescribeRegions",
        "GetMetricStatistics",
    }
)

# USD per million tokens, for the run cost summary.
PRICING = {
    "claude-opus-5": (5.00, 25.00),
    "claude-sonnet-5": (2.00, 10.00),
    "claude-haiku-4-5": (1.00, 5.00),
}


def demo_region():
    """The region the built-in demo account pretends to be in."""
    from demo_data import REGION

    return REGION


class ReadOnlyViolation(Exception):
    """Raised when the agent attempts an AWS call outside the allowlist."""


class ReadOnlyGuard:
    """Enforces the read-only contract at the botocore layer.

    A system prompt that says "you are read-only" is a request; the model is
    free to try a mutating call anyway, and an over-broad IAM role would let it
    land. This registers on `before-parameter-build`, which botocore fires for
    every operation on every client built from the session, before the request
    is signed or sent. An operation outside the allowlist raises there, so the
    call never reaches AWS.

    The guard is bound to the session rather than to individual clients, so a
    tool that creates a new client for a different service or region inherits it
    automatically and cannot accidentally opt out.
    """

    def __init__(self, allowed=ALLOWED_OPERATIONS):
        self.allowed = allowed
        self.attempted = []

    def __call__(self, params, model, **kwargs):
        self.attempted.append(model.name)
        if model.name not in self.allowed:
            raise ReadOnlyViolation(
                f"{model.name} is not on the read-only allowlist; refusing to send it."
            )


def build_session(guard=None, **session_kwargs):
    """A boto3 session that can only perform allowlisted reads."""
    session = boto3.Session(**session_kwargs)
    session.events.register("before-parameter-build", guard or ReadOnlyGuard())
    return session


class AgentState:
    """Session-scoped state the tool functions read from.

    The tool decorator builds schemas from plain function signatures, so the
    AWS session and the findings list are held here rather than threaded
    through every tool as arguments the model would otherwise have to supply.
    """

    def __init__(self, session=None, default_region=DEFAULT_REGION):
        self.session = session
        self.default_region = default_region
        self.findings = []
        self.tool_calls = []


STATE = AgentState()


def _client(service, region):
    """Guarded client for `service`. Never call boto3.client directly here."""
    if STATE.session is None:
        raise RuntimeError("AgentState.session is not configured")
    return STATE.session.client(service, region_name=region or STATE.default_region)


def _aws_errors(fn):
    """Turn AWS failures into tool results the model can react to.

    An exception raised out of a tool ends the run. A returned error string
    becomes a tool result, so the model can correct itself — retry a region that
    is not enabled, or drop a filter that matched nothing — instead of dying on
    the first bad guess. A ReadOnlyViolation is deliberately *not* caught: an
    attempt to mutate the account is a bug in the agent, not a hint to retry.
    """

    # functools.wraps is load-bearing, not cosmetic. The tool schema sent to the
    # model is generated from this function's signature and docstring, and a bare
    # (*args, **kwargs) wrapper erases both — the schema then fails to build at
    # all. wraps sets __wrapped__, which the schema generator follows back to the
    # real signature.
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        STATE.tool_calls.append(fn.__name__)
        try:
            return fn(*args, **kwargs)
        except (BotoCoreError, ClientError) as exc:
            return f"Error calling AWS: {exc}"

    return wrapper


# --------------------------------------------------------------------------
# Tools. Each is read-only; the guard above is what makes that a guarantee.
# --------------------------------------------------------------------------


@_aws_errors
def list_instances(region: str | None = None, states: list[str] | None = None) -> str:
    """List EC2 instances with their type, state, AZ, IPs and launch time.

    Args:
        region: AWS region to query. Defaults to the region the agent was started with.
        states: Optional state filter, e.g. ["running", "stopped"]. Omit for all states.
    """
    region = region or STATE.default_region
    # Reuses ec2_checker's paginated collector so the agent and the CLI report
    # cannot disagree about what is in the account.
    instances = ec2_checker.collect_instances(region, states, session=STATE.session)
    if not instances:
        return f"No instances found in {region}" + (f" with states {states}" if states else "")

    now = datetime.now(timezone.utc)
    for inst in instances:
        launched = datetime.fromisoformat(inst["launch_time"])
        inst["age_days"] = round((now - launched).total_seconds() / 86400, 1)
    return json.dumps(instances, indent=2)


@_aws_errors
def list_security_groups(region: str | None = None, group_ids: list[str] | None = None) -> str:
    """List security groups and their inbound rules.

    Each rule is annotated with `open_to_internet`, true when the rule admits
    0.0.0.0/0 or ::/0. Use it to spot unrestricted ingress, especially on
    administrative ports such as 22 and 3389.

    Args:
        region: AWS region to query. Defaults to the agent's region.
        group_ids: Optional list of security group IDs. Omit to list all groups.
    """
    region = region or STATE.default_region
    ec2 = _client("ec2", region)

    kwargs = {"GroupIds": group_ids} if group_ids else {}
    groups = []
    # Paginated for the same reason describe_instances is: a partial answer to
    # "is anything open to the internet" is worse than no answer.
    for page in ec2.get_paginator("describe_security_groups").paginate(**kwargs):
        for group in page["SecurityGroups"]:
            rules = []
            for perm in group.get("IpPermissions", []):
                cidrs = [r["CidrIp"] for r in perm.get("IpRanges", [])]
                cidrs += [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", [])]
                rules.append(
                    {
                        "protocol": perm.get("IpProtocol"),
                        "from_port": perm.get("FromPort"),
                        "to_port": perm.get("ToPort"),
                        "cidrs": cidrs,
                        "open_to_internet": "0.0.0.0/0" in cidrs or "::/0" in cidrs,
                    }
                )
            groups.append(
                {
                    "group_id": group["GroupId"],
                    "group_name": group.get("GroupName"),
                    "description": group.get("Description"),
                    "vpc_id": group.get("VpcId"),
                    "inbound_rules": rules,
                }
            )
    return json.dumps(groups, indent=2) if groups else f"No security groups found in {region}"


@_aws_errors
def list_volumes(region: str | None = None, unattached_only: bool = False) -> str:
    """List EBS volumes, their size, type, state and attachments.

    Unattached ("available") volumes still bill at full rate, so they are a
    common source of quiet spend after an instance is terminated.

    Args:
        region: AWS region to query. Defaults to the agent's region.
        unattached_only: When true, return only volumes in the "available" state.
    """
    region = region or STATE.default_region
    ec2 = _client("ec2", region)

    filters = [{"Name": "status", "Values": ["available"]}] if unattached_only else []
    volumes = []
    for page in ec2.get_paginator("describe_volumes").paginate(Filters=filters):
        for vol in page["Volumes"]:
            volumes.append(
                {
                    "volume_id": vol["VolumeId"],
                    "size_gib": vol["Size"],
                    "volume_type": vol["VolumeType"],
                    "state": vol["State"],
                    "created": vol["CreateTime"].isoformat(),
                    "attached_to": [a["InstanceId"] for a in vol.get("Attachments", [])],
                    "encrypted": vol.get("Encrypted", False),
                }
            )
    return json.dumps(volumes, indent=2) if volumes else f"No matching volumes in {region}"


@_aws_errors
def get_cpu_utilization(instance_id: str, region: str | None = None, days: int = 14) -> str:
    """Get daily average and maximum CPU utilization for one instance.

    Use this to distinguish a genuinely idle instance from one that is merely
    quiet right now. A running instance whose maximum CPU never rises above a
    few percent across the window is a real cost finding; a low average with
    high peaks is a batch workload and is not.

    Args:
        instance_id: The instance to measure, e.g. i-0a1b2c3d4e5f67890.
        region: AWS region the instance is in. Defaults to the agent's region.
        days: Size of the lookback window in days. Defaults to 14.
    """
    region = region or STATE.default_region
    cloudwatch = _client("cloudwatch", region)

    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    response = cloudwatch.get_metric_statistics(
        Namespace="AWS/EC2",
        MetricName="CPUUtilization",
        Dimensions=[{"Name": "InstanceId", "Value": instance_id}],
        StartTime=start,
        EndTime=end,
        Period=86400,
        Statistics=["Average", "Maximum"],
    )

    points = sorted(response.get("Datapoints", []), key=lambda d: d["Timestamp"])
    if not points:
        # Absence of data is not evidence of idleness — say so explicitly rather
        # than let the model read an empty list as "zero CPU".
        return (
            f"No CloudWatch datapoints for {instance_id} over the last {days} days. "
            "The instance may be stopped, newly launched, or in another region. "
            "Do not treat this as evidence that it is idle."
        )

    averages = [p["Average"] for p in points]
    summary = {
        "instance_id": instance_id,
        "window_days": days,
        "datapoint_count": len(points),
        "mean_of_daily_averages": round(sum(averages) / len(averages), 3),
        "peak_cpu_percent": round(max(p["Maximum"] for p in points), 3),
        "daily": [
            {
                "date": p["Timestamp"].date().isoformat(),
                "avg": round(p["Average"], 3),
                "max": round(p["Maximum"], 3),
            }
            for p in points
        ],
    }
    return json.dumps(summary, indent=2)


@_aws_errors
def list_regions() -> str:
    """List the EC2 regions enabled for this account.

    Call this before a multi-region sweep. Querying a region that is not enabled
    returns an auth error rather than an empty result, so guessing region names
    wastes turns.
    """
    ec2 = _client("ec2", STATE.default_region)
    response = ec2.describe_regions()
    return json.dumps(sorted(r["RegionName"] for r in response["Regions"]))


def record_finding(
    severity: str,
    category: str,
    resource_id: str,
    summary: str,
    evidence: str,
    recommendation: str,
    region: str | None = None,
) -> str:
    """Record one confirmed finding in the structured report.

    Call this once per distinct issue, only after you have the evidence in hand
    from another tool. Do not record a finding you have not verified, and do not
    record one finding per instance when a single misconfiguration explains all
    of them — record the cause.

    Args:
        severity: One of "high", "medium", "low", or "info".
        category: Short slug, e.g. "cost", "security", "hygiene".
        resource_id: The AWS resource this concerns, e.g. i-0abc... or sg-0abc...
        summary: One sentence stating the issue.
        evidence: The specific observation supporting it, with concrete numbers.
        recommendation: The suggested action, phrased for a human to carry out.
        region: Region of the resource. Defaults to the agent's region.
    """
    STATE.tool_calls.append("record_finding")
    severity = severity.lower().strip()
    if severity not in {"high", "medium", "low", "info"}:
        return f"Rejected: severity must be high, medium, low or info (got {severity!r})."

    STATE.findings.append(
        {
            "severity": severity,
            "category": category,
            "resource_id": resource_id,
            "region": region or STATE.default_region,
            "summary": summary,
            "evidence": evidence,
            "recommendation": recommendation,
        }
    )
    return f"Recorded {severity} finding for {resource_id} ({len(STATE.findings)} so far)."


TOOL_FUNCTIONS = [
    list_instances,
    list_security_groups,
    list_volumes,
    get_cpu_utilization,
    list_regions,
    record_finding,
]


SYSTEM_PROMPT = """You are an AWS infrastructure analyst working through a read-only \
interface to one account. You investigate EC2 footprints and report what you can prove.

Your tools cannot change anything. Every AWS call you make is checked against a read-only \
allowlist before it is sent, so requests to start, stop, terminate, or reconfigure \
resources cannot be carried out. If someone asks for one, say plainly that this interface \
is read-only and describe the change they would need to make themselves.

How to work:

- Gather evidence before concluding. `list_instances` tells you what exists; it does not \
tell you whether something is idle. To claim an instance is idle, check `get_cpu_utilization` \
and cite the numbers.
- Distinguish absence of data from evidence. No CloudWatch datapoints means you could not \
measure, not that utilisation was zero. Say which one you mean.
- Prefer the cause over the symptom. Twelve instances sharing one wide-open security group \
is one finding about that group, not twelve findings.
- Call `record_finding` for each issue you have verified, with concrete numbers in the \
evidence field. Skip it when there is nothing to report; an empty findings list is a valid \
and useful result.
- Note what you did not check. If you examined one region, say so — silence reads as \
coverage you did not have.

Then write a short plain-English summary for someone deciding what to do next. Lead with \
what matters. State what you actually observed, not what is typically true of AWS accounts."""

AUDIT_PROMPT = """Audit this AWS account's EC2 footprint and record what you find.

Cover, at minimum:
1. Cost — running instances that look idle (verify with CPU metrics before claiming it), \
stopped instances still holding storage, and unattached EBS volumes.
2. Security — security groups admitting 0.0.0.0/0, and whether administrative ports \
(22, 3389) or databases are exposed. Note which instances are actually affected.
3. Hygiene — untagged instances, long-lived instances that look forgotten, unencrypted volumes.

Record a finding for each verified issue, then summarise the account's overall posture and \
state clearly which regions you checked."""


def run_agent(question, *, region, model, effort, max_iterations, verbose=False, demo=False):
    """Run one agent turn to completion. Returns (answer, findings, usage)."""
    import anthropic
    from anthropic import beta_tool

    client = anthropic.Anthropic()
    tools = [beta_tool(fn) for fn in TOOL_FUNCTIONS]

    if demo:
        # A fixed fake account with no network behind it, so the agent can be
        # run and demonstrated without AWS credentials.
        from demo_data import DemoSession

        STATE.session = DemoSession()
    else:
        STATE.session = build_session(region_name=region)
    STATE.default_region = region
    STATE.findings = []
    STATE.tool_calls = []

    runner = client.beta.messages.tool_runner(
        model=model,
        max_tokens=16000,
        max_iterations=max_iterations,
        # Stable prefix, cached: the system prompt and tool schemas are identical
        # across runs, so repeated invocations pay ~10% for this portion.
        system=[{"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}],
        thinking={"type": "adaptive"},
        output_config={"effort": effort},
        tools=tools,
        messages=[{"role": "user", "content": f"Region under review: {region}.\n\n{question}"}],
    )

    usage = {
        "input_tokens": 0,
        "output_tokens": 0,
        "cache_read_input_tokens": 0,
        "cache_creation_input_tokens": 0,
        "iterations": 0,
    }
    answer_parts = []

    # Wall-clock is the question people actually ask first, and it is not
    # predictable from the question: it depends on how many round trips the
    # model needs. Measuring it costs nothing, so the run reports its own.
    started = time.monotonic()
    turn_started = started

    for message in runner:
        now = time.monotonic()
        turn_seconds, turn_started = now - turn_started, now
        usage["iterations"] += 1
        usage["input_tokens"] += message.usage.input_tokens
        usage["output_tokens"] += message.usage.output_tokens
        usage["cache_read_input_tokens"] += message.usage.cache_read_input_tokens or 0
        usage["cache_creation_input_tokens"] += message.usage.cache_creation_input_tokens or 0

        text = "".join(b.text for b in message.content if b.type == "text")
        if text.strip():
            answer_parts.append(text.strip())
        if verbose:
            # Each interval covers one API round trip plus the AWS calls it
            # triggered, which is the unit that actually adds up to the total.
            calls = [b.name for b in message.content if b.type == "tool_use"]
            label = ", ".join(calls) if calls else "writing answer"
            print(f"  [{usage['iterations']:>2}] {turn_seconds:5.1f}s  {label}", file=sys.stderr)

        # max_iterations stops the runner mid-investigation. Saying so beats
        # presenting a truncated answer as a complete one.
        if usage["iterations"] >= max_iterations and message.stop_reason == "tool_use":
            answer_parts.append(
                f"\n[Stopped at the {max_iterations}-iteration limit with work still in "
                "progress. This answer is incomplete; re-run with a higher --max-iterations.]"
            )

    usage["elapsed_seconds"] = round(time.monotonic() - started, 1)
    return "\n\n".join(answer_parts), list(STATE.findings), usage


def estimate_cost(model, usage):
    """Approximate USD for a run.

    The three input counters do not overlap: `input_tokens` is the uncached
    remainder, billed at full rate, while cache reads (~0.1x) and cache writes
    (~1.25x) are reported separately. Subtracting one from another double-counts
    the discount and quietly under-reports the bill.
    """
    if model not in PRICING:
        return None
    input_rate, output_rate = PRICING[model]
    return (
        usage["input_tokens"] / 1e6 * input_rate
        + usage["cache_read_input_tokens"] / 1e6 * input_rate * 0.1
        + usage.get("cache_creation_input_tokens", 0) / 1e6 * input_rate * 1.25
        + usage["output_tokens"] / 1e6 * output_rate
    )


def main():
    parser = argparse.ArgumentParser(
        description="Ask questions about an AWS account's EC2 footprint. Read-only.",
        epilog='Example: python3 ec2_agent.py "which running instances are idle?"',
    )
    parser.add_argument("question", nargs="?", help="what to ask, in plain English")
    parser.add_argument("--audit", action="store_true", help="run the standard cost/security/hygiene audit")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="run against a built-in fake account; needs no AWS credentials",
    )
    parser.add_argument("--region", default=DEFAULT_REGION, help=f"AWS region (default: {DEFAULT_REGION})")
    parser.add_argument("--model", default=DEFAULT_MODEL, help=f"Claude model (default: {DEFAULT_MODEL})")
    parser.add_argument(
        "--effort",
        default="high",
        choices=["low", "medium", "high", "xhigh", "max"],
        help="reasoning effort; lower is cheaper and more terse (default: high)",
    )
    parser.add_argument("--max-iterations", type=int, default=25, help="cap on agent turns (default: 25)")
    parser.add_argument("--output", help="write findings JSON to this path")
    parser.add_argument("--verbose", action="store_true", help="trace tool calls to stderr")
    args = parser.parse_args()

    if not args.question and not args.audit:
        parser.error("give a question, or pass --audit")
    question = AUDIT_PROMPT if args.audit else args.question

    if args.demo:
        args.region = demo_region()
        print(f"[demo mode: built-in fake account, no AWS credentials used]\n", file=sys.stderr)

    if not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")):
        print(
            "No Anthropic credentials found. Set ANTHROPIC_API_KEY, or run `ant auth login`.",
            file=sys.stderr,
        )
        return 2

    try:
        import anthropic
    except ImportError:
        print("The anthropic SDK is not installed. Run: pip install -r requirements.txt", file=sys.stderr)
        return 2

    try:
        answer, findings, usage = run_agent(
            question,
            region=args.region,
            model=args.model,
            effort=args.effort,
            max_iterations=args.max_iterations,
            verbose=args.verbose,
            demo=args.demo,
        )
    except ReadOnlyViolation as exc:
        # The guard held. This is a bug worth surfacing loudly, not a warning.
        print(f"\nRead-only guard blocked a write attempt: {exc}", file=sys.stderr)
        return 1
    except (BotoCoreError, ClientError) as exc:
        print(f"AWS call failed: {exc}", file=sys.stderr)
        return 1
    except anthropic.APIError as exc:
        # Bad key, rate limit, or a network failure mid-run. Same contract as the
        # AWS path: a readable line and a non-zero exit, never a traceback.
        print(f"Claude API call failed: {exc}", file=sys.stderr)
        return 1

    print(answer)

    if findings:
        by_severity = {}
        for f in findings:
            by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        order = ["high", "medium", "low", "info"]
        counts = ",  ".join(f"{s}: {by_severity[s]}" for s in order if s in by_severity)
        print(f"\n{len(findings)} finding(s) — {counts}")
    else:
        print("\nNo findings recorded.")

    if args.output:
        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "region": args.region,
            "model": args.model,
            "question": question,
            "summary": answer,
            # Sorted so two runs of the same audit diff cleanly: an added or
            # resolved finding shows up as itself, not as reordered noise.
            "findings": sorted(findings, key=lambda f: (f["severity"], f["resource_id"])),
        }
        with open(args.output, "w") as fh:
            json.dump(report, fh, indent=2)
        print(f"Findings written to {args.output}")

    cost = estimate_cost(args.model, usage)
    detail = (
        f"{usage['elapsed_seconds']}s, {usage['iterations']} iterations, "
        f"{usage['input_tokens']:,} in / {usage['output_tokens']:,} out"
    )
    print(f"[{detail}" + (f", ~${cost:.3f}]" if cost is not None else "]"), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
