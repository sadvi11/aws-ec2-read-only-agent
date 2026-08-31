# Contributing

Contributions welcome — particularly new read-only checks, and new attempts to
get past the guard.

## Running it

```bash
pip install -r requirements.txt
python -m unittest test_ec2_agent      # 36 tests. No AWS credentials, no network.
python ec2_agent.py --demo             # runs against a built-in fake account
```

The fake account is not a happy path: it contains instances and configurations
that should produce findings, so a change that quietly stops detecting things
shows up as a failing test rather than as silence.

## The rule for this repository

**The read-only contract is enforced in code, never in a prompt.** If you add a
capability, add the operation to the allowlist explicitly — do not widen the
guard, and do not rely on IAM being configured correctly to make it safe.

CI removes the allowlist on purpose and fails the build if the tests still pass
without it. That currently turns 14 of the 36 tests red. If your change means
the guard can be removed without a test noticing, the tests are wrong.

## Adding an AWS call

1. Check whether boto3 offers a paginator: `client.can_paginate("operation")`.
   If it does, use it. An inventory that silently under-reports is worse than no
   inventory, because people trust the number.
2. Add the operation to `READ_ONLY_OPERATIONS`.
3. Update the minimum IAM policy in `README.md` so the documented permissions
   still match what the code actually calls.
4. Add a test that fails if the operation is removed from the allowlist.

## Tests

No test may require AWS credentials or reach the network. If a test cannot run
offline, it will not run in CI, and a test that does not run is not a test.
