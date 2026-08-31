# Security policy

## Reporting a vulnerability

Open a [private security advisory](https://github.com/sadvi11/aws-ec2-read-only-agent/security/advisories/new),
or email **sadhvisharma763@gmail.com**. Please do not open a public issue for a
weakness in the read-only guard.

## The threat model

This tool gives a language model access to a cloud account. The model is the
untrusted component.

**1. The read-only contract is enforced in code, not in the prompt.** A system
prompt saying "you are read-only" is a request, and a model can be argued out of
a request. `ReadOnlyGuard` registers on botocore's `before-parameter-build`
event, which fires for every operation on every client built from the session.
An operation outside the allowlist raises there — **before the request is signed
or sent.** A model persuaded to terminate an instance still cannot: the call
never leaves the process.

**2. The guard does not depend on IAM being right.** Least-privilege IAM is the
correct second layer and this repository documents the minimum policy for each
tool. But an over-broad role is a common reality, and this guard holds
regardless of what the role permits.

**3. New tools inherit the guard.** Because it is registered on the session
rather than wrapped around individual calls, a tool that reaches for a new
service or region is covered automatically rather than by remembering to add it.

**4. Under-reporting is treated as a failure.** `describe_instances` is
paginated; reading only the first page silently under-reports, and an inventory
that quietly under-reports is worse than no inventory because people trust the
number. Paginators are used for every operation that supports one.

## What is out of scope

- The correctness of the AWS credentials supplied to it. This tool restricts
  what can be called, not who you are.
- Costs incurred by the language model provider. The tool prints token usage and
  approximate cost to stderr after every run.

## Verification

`python -m unittest test_ec2_agent` runs 36 tests with no credentials and no
network calls to AWS. CI removes the allowlist on purpose and fails the build if
the suite still passes without it — locally that turns 14 of the 36 tests red.
