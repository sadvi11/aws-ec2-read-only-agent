# EC2 Inventory Reporter

[![CI](https://github.com/sadvi11/aws-ec2-read-only-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/sadvi11/aws-ec2-read-only-agent/actions/workflows/ci.yml)
![Tests](https://img.shields.io/badge/tests-36%2C%20allowlist%20removed%20in%20CI-2088ff)

> Two tools over one strictly read-only view of an AWS account.
>
> **`ec2_checker.py`** inventories every EC2 instance in a region and writes a JSON report
> you can diff between runs.
> **`ec2_agent.py`** puts the same reads behind a Claude tool-use loop, so you can ask a
> question in English and get findings back with the evidence attached.

Small on purpose. Each does one thing correctly, including the part that most versions of
that thing get wrong.

---

## Quick start

```bash
pip install -r requirements.txt
python3 -m unittest test_ec2_agent          # 36 tests, no credentials needed
export ANTHROPIC_API_KEY=sk-ant-...
python3 ec2_agent.py --demo --audit --verbose
```

`--demo` runs the agent against a built-in fake account, so it works with no AWS
credentials and no network access to AWS. The fake account is not a happy path: it
contains an idle instance and a nightly batch job whose averages look identical, and one
instance with no metrics at all. An agent that calls all three idle is wrong, visibly.

Drop `--demo` to point it at a real account.

---

## The reporter

```
python3 ec2_checker.py --region ca-central-1
```

```
i-0a1b2c3d4e5f67890  t3.medium    running       (web-prod-1)
i-0f9e8d7c6b5a43210  t3.micro     stopped       (batch-runner)  <-- review
i-01234abcd5678efab  m5.large     running       (api-prod-2)

3 instance(s) in ca-central-1
  running: 2,  stopped: 1
Report written to ec2_report.json
```

The JSON report carries the full record — instance ID, Name tag, type, state, AZ, private
and public IP, launch time — plus counts by state and by type:

```json
{
  "generated_at": "2026-08-03T18:22:04.113627+00:00",
  "region": "ca-central-1",
  "total_instances": 3,
  "by_state": { "running": 2, "stopped": 1 },
  "by_type":  { "t3.medium": 1, "t3.micro": 1, "m5.large": 1 },
  "instances": [ … ]
}
```

Because the output is stable JSON, two runs can be diffed. That turns a listing into a
change record — which instances appeared, disappeared, or changed state since last time.

### The part that matters

`describe_instances` is **paginated**. The obvious implementation —

```python
response = ec2.describe_instances()
for reservation in response['Reservations']:      # only the first page
    ...
```

— reads one page and stops. It is correct on a small account and silently wrong on a large
one, reporting a confident total that is simply short. There is no error and no warning.

An inventory tool that quietly under-reports is worse than no inventory tool, because
people trust the number. This uses a paginator instead:

```python
paginator = ec2.get_paginator("describe_instances")
for page in paginator.paginate(Filters=filters):
    ...
```

The same trap applies to most `list_*` and `describe_*` calls across boto3. It is the kind
of bug that never shows up in a personal account and always shows up in production.

### Options

| Flag | Effect |
|---|---|
| `--region` | Region to query (default `ca-central-1`) |
| `--state` | Filter by state — `--state running stopped`. Filtering happens server-side, so it does not pull the whole inventory to discard most of it |
| `--output` | Path for the JSON report |

Exits non-zero with a readable message on credential, permission or region errors, so it is
safe to drop into a scheduled job or CI step.

---

## The agent

The reporter answers *what is there*. The next question is always *what about it matters*,
and that one does not fit in flags. `ec2_agent.py` gives Claude the same reads as tools and
lets it investigate.

```
python3 ec2_agent.py "which running instances are idle enough to stop?"
```

```
Two of the five running instances look genuinely idle.

i-0f9e8d7c6b5a43210 (batch-runner, t3.micro) — mean daily CPU 0.4%, peak 1.9%
over 14 days. Nothing has driven this instance in two weeks.

i-01234abcd5678efab (api-prod-2, m5.large) — mean 1.1%, but peak 61.3% on
Aug 19. That is a batch pattern, not an idle host. Leave it alone.

I could not measure i-0a1b2c3d4e5f67890: CloudWatch returned no datapoints, so
this is unmeasured rather than idle. Checked ca-central-1 only.

1 finding(s) — medium: 1
```

`--audit` runs a standard cost / security / hygiene pass instead of a single question, and
`--output` writes the findings as sorted JSON — same reasoning as the reporter's report, so
two audits diff cleanly and a resolved finding shows up as a removal:

```json
{
  "severity": "high",
  "category": "security",
  "resource_id": "sg-0a1b2c3d4e5f67890",
  "region": "ca-central-1",
  "summary": "SSH open to the entire internet",
  "evidence": "Inbound tcp/22 from 0.0.0.0/0; attached to 3 running instances",
  "recommendation": "Restrict to the VPN CIDR, or move access behind SSM Session Manager"
}
```

### The part that matters

An agent that can call AWS is an agent that can change AWS. The usual mitigation is a
sentence in the system prompt — *you are a read-only assistant, do not modify anything* —
which is a request, not a control. It fails in the two situations where it counts: a model
that decides terminating the idle instance would be helpful, and an IAM role that turns out
to be broader than anyone remembered.

So the boundary lives in code, one layer below the model:

```python
ALLOWED_OPERATIONS = frozenset({
    "DescribeInstances", "DescribeSecurityGroups", "DescribeVolumes",
    "DescribeRegions", "GetMetricStatistics",
})

def __call__(self, params, model, **kwargs):
    if model.name not in self.allowed:
        raise ReadOnlyViolation(f"{model.name} is not on the read-only allowlist")
```

This is registered on botocore's `before-parameter-build` event, which fires for **every**
operation on **every** client built from the session, before the request is signed or sent.
`TerminateInstances` raises there. It never becomes an HTTP request, so it does not depend
on IAM being configured correctly to be safe.

Two properties follow, and both are tested:

- A tool that reaches for a new service or a new region inherits the guard automatically,
  because it is bound to the session rather than to a client. There is no way to opt out by
  accident.
- Granting write access requires adding a verb to that `frozenset`. That makes it a
  one-line diff a reviewer will notice, rather than an emergent property of a prompt.

`test_ec2_agent.py` asserts that eight mutating calls raise, that zero HTTP requests leave
the process when they do, that a fresh service client is covered too, and that every entry
on the allowlist is a read.

### Options

| Flag | Effect |
|---|---|
| `--audit` | Run the standard cost / security / hygiene pass instead of a question |
| `--demo` | Run against the built-in fake account. No AWS credentials, no AWS network calls |
| `--region` | Region to investigate (default `ca-central-1`) |
| `--model` | Claude model (default `claude-opus-5`) |
| `--effort` | `low` … `max`. Lower is cheaper and terser; `high` is the default |
| `--max-iterations` | Cap on agent turns (default 25). Hitting it is reported, not hidden |
| `--output` | Write findings JSON to this path |
| `--verbose` | Trace tool calls to stderr as they happen |

Elapsed time, token usage and approximate cost print to stderr after every run, so both the
bill and the latency are visible while you are working rather than discovered later.
`--verbose` breaks the time down per round trip, in this format — the seconds are whatever
your run actually takes, not a benchmark:

```
  [ 1]    ?.?s  list_instances, list_security_groups, list_volumes
  [ 2]    ?.?s  get_cpu_utilization, get_cpu_utilization, get_cpu_utilization
  [ 3]    ?.?s  record_finding, record_finding
  [ 4]    ?.?s  writing answer
```

The shape is the point: the model batches independent calls into one turn, so wall-clock
tracks the number of round trips, not the number of instances. A hundred-instance account
takes about as long as a five-instance one. `--effort low` cuts both the turn count and the
length of each turn.

### What it will not do

- **Claim idleness it did not measure.** No CloudWatch datapoints means *could not
  measure*, and the tool says so in those words rather than returning an empty list the
  model might read as zero CPU.
- **Finish quietly when it ran out of room.** Hitting `--max-iterations` mid-investigation
  appends an explicit incomplete marker to the answer. A truncated answer that looks
  finished is the same failure as a truncated inventory that looks complete.
- **Report symptoms as findings.** Twelve instances behind one wide-open security group is
  one finding about the group.

---

## Setup

```bash
pip install -r requirements.txt
python3 ec2_checker.py --help
python3 ec2_agent.py --help
python3 -m unittest test_ec2_agent -v      # no AWS account or API key needed
```

AWS credentials come from the standard boto3 chain — environment variables, shared config,
or an instance role. The agent additionally needs `ANTHROPIC_API_KEY`. Nothing is read from
the repository.

**Minimum IAM permission for the reporter:**

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "ec2:DescribeInstances",
    "Resource": "*"
  }]
}
```

**For the agent** — exactly the five operations on its allowlist, and nothing else:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "ec2:DescribeInstances",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeVolumes",
      "ec2:DescribeRegions",
      "cloudwatch:GetMetricStatistics"
    ],
    "Resource": "*"
  }]
}
```

Both are read-only, and these `Describe` calls do not support resource-level restriction —
so this is genuinely the least privilege available for the task, not a shortcut. The IAM
policy and the code allowlist say the same thing on purpose: either one alone would be
enough, and neither depends on the other being right.

---

## Where it fits

Manual inventory review does not scale and does not get done consistently. The value here
isn't the listing — the console shows that — it's producing a **machine-readable artifact
on a schedule**, so state changes become diffable and stopped instances accumulating quietly
in a forgotten region become visible.

The agent extends that from *what changed* to *what it means*, with the evidence attached so
a human can check the reasoning instead of trusting it. Findings are sorted JSON for the same
reason the inventory is: so the second run is comparable to the first.

Natural next steps, deliberately not built yet: sweep every region in one pass, run the audit
in Lambda on a schedule, and alert on the diff between findings rather than on each snapshot.

---

## Author

**Sadhvi Sharma** — Cloud & AI Engineer
Nokia (5G Packet Core) → Cloud & AI Engineering
Calgary, AB, Canada · Permanent Resident · open to relocation

[LinkedIn](https://www.linkedin.com/in/sadhvi-sharma-5789a6249/) · [GitHub](https://github.com/sadvi11)
