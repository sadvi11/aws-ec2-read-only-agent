# WHY I Built This

## The problem

Cloud inventory drifts. Instances get launched for a test and never terminated, a region
nobody uses accumulates stopped volumes, and the only person who knows what `i-0a1b2c…`
was for has moved teams.

The console will show you the current state, but it will not tell you what *changed*. That
is the actual question in a cost review or a security audit: not "what is running" but
"what is running that was not running last week, and who launched it."

## Why a script rather than the console

Three properties the console cannot give you:

**It is repeatable.** The same command produces the same shape of output every time, so
runs are comparable.

**It is diffable.** Stable JSON means `diff` turns two snapshots into a change log. This is
where the value actually is — a listing is a fact, a diff is a finding.

**It is schedulable.** Anything that depends on a human remembering to look gets done
inconsistently and then not at all.

## Why pagination was the thing worth getting right

The first version of this script read one page of `describe_instances` and reported the
count confidently. On my account, with a handful of instances, it was correct — and it
would have stayed correct right up until it was used somewhere with enough instances to
paginate, where it would have under-reported without any error.

That failure mode is the interesting one: it does not crash, it lies. And the person
reading the report has no way to tell. Fixing it meant switching to a paginator, which is
three lines — the work was noticing, not typing.

The same pattern applies across most boto3 `list_*` and `describe_*` calls. I now treat a
raw response read without a paginator as a bug by default.

## Why least privilege was explicit

The IAM policy in the README grants exactly `ec2:DescribeInstances` and nothing else. It is
a read-only tool and the permissions should say so, so that granting it to a scheduled job
is an easy decision rather than one requiring thought.

## Why the agent came next

The reporter answers "what is in this account." Nobody actually wants that answer — they
want "what in this account is costing money for nothing" or "what is reachable from the
internet." Those questions are one step past a listing, and every version of that step I
could encode as a flag was either too rigid to be useful or too vague to be trusted.

`--idle` is the example. Idle by what definition? Average CPU under some threshold catches
a batch job that runs hard for ten minutes a night and sits quiet the rest of the time — and
recommending you shut it down is worse than saying nothing. The judgement is the work, and it
needs to look at the metrics before it decides. That is the shape of thing an agent is
actually for.

So the agent gets the same reads as tools and has to argue for its conclusions. A finding
carries the evidence that produced it — the actual CPU numbers, the actual CIDR — so a human
can check the reasoning rather than trust it. An assistant that is confidently wrong about
your infrastructure is worse than no assistant, for the same reason a report that
under-counts is worse than no report: both get believed.

## Why the read-only rule is code and not a prompt

The first version told the model it was read-only in the system prompt. That works right up
until it doesn't, and it fails in a specific way: the model concludes that terminating the
idle instance is the helpful thing to do, and if the IAM role happens to allow it, it
happens. The prompt was never a control. It was a request that had been reliably granted so
far.

The fix was to move the rule underneath the model. Botocore fires an event before every API
call it builds, so the allowlist lives there — an operation that isn't on it raises before
the request is signed, let alone sent. `TerminateInstances` cannot reach AWS from this
process. Not "won't"; cannot.

Two things I only appreciated after writing it. Binding the guard to the *session* rather
than to a client means a tool that spins up a client for a new service or region inherits
it without knowing it exists, so there is no way to opt out by forgetting. And it makes
write access a visible decision: granting it means adding a verb to a frozenset, which is a
one-line diff in review, instead of an emergent consequence of prompt wording nobody
re-reads.

The IAM policy in the README restricts the same five operations. That is deliberate
duplication. Either layer alone would be enough, which is the point — neither has to be
right for the account to be safe.

I would rather write the test that proves `TerminateInstances` raises than write a sentence
in a prompt asking the model not to try it.

## The Nokia connection

At Nokia I worked shifts monitoring network nodes, and the lesson that stuck was that
manual checking is not monitoring. A human checking on a schedule finds problems at the
rate the human checks, not at the rate problems occur — and the gap between those two
numbers is where incidents live.

Automating the check is the easy half. The half that matters is making the output something
a machine can compare, so the system tells you what changed instead of asking you to
remember.

## Scope

This is deliberately a small pair of tools, not a platform. Multi-region sweep in a single
pass, scheduled execution in Lambda, and alerting on the diff between findings rather than
on each snapshot are the obvious next steps, and are not built here.

The agent's tool surface is five AWS reads. It could be twenty — load balancers, snapshots,
unattached elastic IPs — but each additional tool is more context the model carries on every
turn and more surface to get wrong, and I would rather the five it has be ones I can defend.
