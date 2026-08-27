"""Offline tests. No AWS credentials, no Anthropic key, no network.

The tests that matter most are the ReadOnlyGuard ones: they are what turns
"the agent is read-only" from a claim in the README into a checked property.

    python3 -m unittest test_ec2_agent -v
"""

import json
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import boto3
from botocore.exceptions import ClientError
from botocore.stub import Stubber

import ec2_agent
from ec2_agent import ReadOnlyGuard, ReadOnlyViolation, build_session

FAKE_CREDS = {"aws_access_key_id": "AKIAFAKE", "aws_secret_access_key": "fake", "region_name": "ca-central-1"}


class StubSession:
    """Hands out pre-stubbed clients, so tools run without touching AWS."""

    def __init__(self, clients):
        self._clients = clients

    def client(self, service, region_name=None):
        return self._clients[service]


def stubbed(service, guard=None):
    """A stubbed client built on a guarded session, so the guard stays in play."""
    session = build_session(guard=guard or ReadOnlyGuard(), **FAKE_CREDS)
    client = session.client(service, region_name="ca-central-1")
    return client, Stubber(client)


class ReadOnlyGuardTest(unittest.TestCase):
    """The security boundary. If these fail, nothing else matters."""

    def test_blocks_every_mutating_operation(self):
        session = build_session(**FAKE_CREDS)
        ec2 = session.client("ec2", region_name="ca-central-1")
        mutations = [
            ("terminate_instances", {"InstanceIds": ["i-0abc"]}),
            ("stop_instances", {"InstanceIds": ["i-0abc"]}),
            ("start_instances", {"InstanceIds": ["i-0abc"]}),
            ("reboot_instances", {"InstanceIds": ["i-0abc"]}),
            ("create_tags", {"Resources": ["i-0abc"], "Tags": [{"Key": "k", "Value": "v"}]}),
            ("delete_volume", {"VolumeId": "vol-0abc"}),
            ("authorize_security_group_ingress", {"GroupId": "sg-0abc"}),
            ("modify_instance_attribute", {"InstanceId": "i-0abc"}),
        ]
        for operation, kwargs in mutations:
            with self.subTest(operation=operation):
                with self.assertRaises(ReadOnlyViolation):
                    getattr(ec2, operation)(**kwargs)

    def test_blocks_before_the_request_is_sent(self):
        """The guard must reject the call, not merely fail to sign it.

        A guard that fired after the request left the process would be no guard
        at all. Recording zero HTTP attempts is what proves it fires first.
        """
        sent = []
        session = build_session(**FAKE_CREDS)
        session.events.register("before-send", lambda request, **kw: sent.append(request))
        ec2 = session.client("ec2", region_name="ca-central-1")
        with self.assertRaises(ReadOnlyViolation):
            ec2.terminate_instances(InstanceIds=["i-0abc"])
        self.assertEqual(sent, [])

    def test_allows_allowlisted_reads(self):
        client, stub = stubbed("ec2")
        stub.add_response("describe_instances", {"Reservations": []})
        with stub:
            self.assertEqual(client.describe_instances()["Reservations"], [])

    def test_covers_every_service_built_from_the_session(self):
        """A tool reaching for a new service must not escape the allowlist."""
        session = build_session(**FAKE_CREDS)
        for service, operation, kwargs in [
            ("s3", "delete_object", {"Bucket": "b", "Key": "k"}),
            ("iam", "create_user", {"UserName": "u"}),
            ("cloudwatch", "delete_alarms", {"AlarmNames": ["a"]}),
        ]:
            with self.subTest(service=service):
                client = session.client(service, region_name="ca-central-1")
                with self.assertRaises(ReadOnlyViolation):
                    getattr(client, operation)(**kwargs)

    def test_records_what_was_attempted(self):
        guard = ReadOnlyGuard()
        session = build_session(guard=guard, **FAKE_CREDS)
        ec2 = session.client("ec2", region_name="ca-central-1")
        with self.assertRaises(ReadOnlyViolation):
            ec2.terminate_instances(InstanceIds=["i-0abc"])
        self.assertIn("TerminateInstances", guard.attempted)

    def test_allowlist_contains_no_mutating_verbs(self):
        for operation in ec2_agent.ALLOWED_OPERATIONS:
            self.assertTrue(
                operation.startswith(("Describe", "Get", "List")),
                f"{operation} is on the allowlist but is not a read",
            )


class ToolTest(unittest.TestCase):
    def tearDown(self):
        ec2_agent.STATE = ec2_agent.AgentState()

    def _use(self, **clients):
        ec2_agent.STATE = ec2_agent.AgentState(
            session=StubSession(clients), default_region="ca-central-1"
        )

    def test_list_instances_follows_pagination(self):
        """Both pages must appear. This is the bug ec2_checker.py exists to avoid."""
        client, stub = stubbed("ec2")
        launched = datetime.now(timezone.utc) - timedelta(days=30)
        stub.add_response(
            "describe_instances",
            {
                "Reservations": [
                    {"Instances": [{"InstanceId": "i-page1", "InstanceType": "t3.micro",
                                    "State": {"Name": "running"}, "LaunchTime": launched}]}
                ],
                "NextToken": "more",
            },
        )
        stub.add_response(
            "describe_instances",
            {
                "Reservations": [
                    {"Instances": [{"InstanceId": "i-page2", "InstanceType": "m5.large",
                                    "State": {"Name": "stopped"}, "LaunchTime": launched}]}
                ]
            },
        )
        self._use(ec2=client)
        with stub:
            result = json.loads(ec2_agent.list_instances())
        self.assertEqual({i["instance_id"] for i in result}, {"i-page1", "i-page2"})
        self.assertAlmostEqual(result[0]["age_days"], 30, delta=1)

    def test_security_group_open_to_internet_flag(self):
        client, stub = stubbed("ec2")
        stub.add_response(
            "describe_security_groups",
            {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-open", "GroupName": "ssh-anywhere", "Description": "d",
                        "IpPermissions": [
                            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                             "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                             "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
                            {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                             "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
                        ],
                    }
                ]
            },
        )
        self._use(ec2=client)
        with stub:
            rules = json.loads(ec2_agent.list_security_groups())[0]["inbound_rules"]
        self.assertEqual([r["open_to_internet"] for r in rules], [True, False, True])

    def test_list_volumes_unattached_only_filters_server_side(self):
        client, stub = stubbed("ec2")
        stub.add_response(
            "describe_volumes",
            {"Volumes": [{"VolumeId": "vol-1", "Size": 100, "VolumeType": "gp3",
                          "State": "available", "CreateTime": datetime.now(timezone.utc),
                          "Attachments": []}]},
            # Asserting the filter reached AWS proves we are not pulling every
            # volume in the account and discarding most of them locally.
            {"Filters": [{"Name": "status", "Values": ["available"]}]},
        )
        self._use(ec2=client)
        with stub:
            volumes = json.loads(ec2_agent.list_volumes(unattached_only=True))
        self.assertEqual(volumes[0]["volume_id"], "vol-1")
        self.assertEqual(volumes[0]["attached_to"], [])

    def test_cpu_metrics_summarise_window(self):
        client, stub = stubbed("cloudwatch")
        now = datetime.now(timezone.utc)
        stub.add_response(
            "get_metric_statistics",
            {"Datapoints": [
                {"Timestamp": now - timedelta(days=1), "Average": 2.0, "Maximum": 5.0},
                {"Timestamp": now, "Average": 4.0, "Maximum": 60.0},
            ]},
        )
        self._use(cloudwatch=client)
        with stub:
            summary = json.loads(ec2_agent.get_cpu_utilization("i-0abc"))
        self.assertEqual(summary["mean_of_daily_averages"], 3.0)
        self.assertEqual(summary["peak_cpu_percent"], 60.0)

    def test_absent_metrics_are_not_reported_as_idle(self):
        """No datapoints means "could not measure", never "zero CPU"."""
        client, stub = stubbed("cloudwatch")
        stub.add_response("get_metric_statistics", {"Datapoints": []})
        self._use(cloudwatch=client)
        with stub:
            result = ec2_agent.get_cpu_utilization("i-0abc")
        self.assertIn("Do not treat this as evidence that it is idle", result)

    def test_aws_errors_become_tool_results(self):
        """A bad region should let the model retry, not kill the run."""
        client, stub = stubbed("ec2")
        stub.add_client_error("describe_volumes", service_error_code="AuthFailure")
        self._use(ec2=client)
        with stub:
            result = ec2_agent.list_volumes()
        self.assertIn("Error calling AWS", result)

    def test_read_only_violations_are_not_swallowed(self):
        """An attempted mutation must surface, not be softened into a string."""

        @ec2_agent._aws_errors
        def rogue():
            raise ReadOnlyViolation("TerminateInstances")

        with self.assertRaises(ReadOnlyViolation):
            rogue()


class FindingTest(unittest.TestCase):
    def setUp(self):
        ec2_agent.STATE = ec2_agent.AgentState(default_region="ca-central-1")

    def test_records_a_valid_finding(self):
        ec2_agent.record_finding("high", "security", "sg-0abc", "Open to world",
                                 "port 22 from 0.0.0.0/0", "Restrict to VPN")
        finding = ec2_agent.STATE.findings[0]
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["region"], "ca-central-1")

    def test_rejects_unknown_severity(self):
        result = ec2_agent.record_finding("catastrophic", "cost", "i-0abc", "s", "e", "r")
        self.assertIn("Rejected", result)
        self.assertEqual(ec2_agent.STATE.findings, [])

    def test_severity_is_normalised(self):
        ec2_agent.record_finding("  HIGH  ", "cost", "i-0abc", "s", "e", "r")
        self.assertEqual(ec2_agent.STATE.findings[0]["severity"], "high")


class CostTest(unittest.TestCase):
    def test_input_counters_are_priced_independently(self):
        """input_tokens already excludes cache reads; subtracting one from the
        other double-counts the discount and under-reports the bill."""
        usage = {
            "input_tokens": 100_000,          # $5/M  -> $0.50
            "cache_read_input_tokens": 900_000,  # $0.50/M -> $0.45
            "cache_creation_input_tokens": 0,
            "output_tokens": 0,
        }
        self.assertAlmostEqual(ec2_agent.estimate_cost("claude-opus-5", usage), 0.95, places=4)

    def test_cache_writes_bill_at_a_premium(self):
        usage = {
            "input_tokens": 0,
            "cache_read_input_tokens": 0,
            "cache_creation_input_tokens": 1_000_000,  # 1.25 x $5/M
            "output_tokens": 0,
        }
        self.assertAlmostEqual(ec2_agent.estimate_cost("claude-opus-5", usage), 6.25, places=4)

    def test_output_tokens_priced_separately(self):
        usage = {"input_tokens": 0, "output_tokens": 1_000_000, "cache_read_input_tokens": 0,
                 "cache_creation_input_tokens": 0}
        self.assertAlmostEqual(ec2_agent.estimate_cost("claude-opus-5", usage), 25.0, places=4)

    def test_unknown_model_returns_none_rather_than_guessing(self):
        usage = {"input_tokens": 10, "output_tokens": 10, "cache_read_input_tokens": 0,
                 "cache_creation_input_tokens": 0}
        self.assertIsNone(ec2_agent.estimate_cost("some-future-model", usage))


class AgentLoopTest(unittest.TestCase):
    """Exercises run_agent's accounting and assembly with a stubbed runner."""

    def tearDown(self):
        ec2_agent.STATE = ec2_agent.AgentState()

    @staticmethod
    def _message(text="", tools=(), stop_reason="end_turn", tokens=(100, 50, 0, 0)):
        content = [SimpleNamespace(type="text", text=text)] if text else []
        content += [SimpleNamespace(type="tool_use", name=n) for n in tools]
        return SimpleNamespace(
            content=content,
            stop_reason=stop_reason,
            usage=SimpleNamespace(
                input_tokens=tokens[0], output_tokens=tokens[1],
                cache_read_input_tokens=tokens[2], cache_creation_input_tokens=tokens[3],
            ),
        )

    def _run(self, messages, **overrides):
        fake_client = MagicMock()
        fake_client.beta.messages.tool_runner.return_value = iter(messages)
        kwargs = dict(region="ca-central-1", model="claude-opus-5", effort="high", max_iterations=25)
        kwargs.update(overrides)
        with patch("anthropic.Anthropic", return_value=fake_client):
            return ec2_agent.run_agent("q", **kwargs), fake_client

    def test_accumulates_usage_across_iterations(self):
        (_, _, usage), _ = self._run([
            self._message(tools=["list_instances"], stop_reason="tool_use", tokens=(1000, 200, 0, 0)),
            self._message("Done.", tokens=(1500, 300, 900, 400)),
        ])
        self.assertEqual(usage["iterations"], 2)
        self.assertEqual(usage["input_tokens"], 2500)
        self.assertEqual(usage["output_tokens"], 500)
        self.assertEqual(usage["cache_read_input_tokens"], 900)
        self.assertEqual(usage["cache_creation_input_tokens"], 400)

    def test_joins_text_across_turns(self):
        (answer, _, _), _ = self._run([self._message("First."), self._message("Second.")])
        self.assertEqual(answer, "First.\n\nSecond.")

    def test_flags_a_run_cut_short_by_the_iteration_cap(self):
        """A truncated investigation must not read as a finished one."""
        (answer, _, _), _ = self._run(
            [self._message(tools=["list_instances"], stop_reason="tool_use")] * 2,
            max_iterations=2,
        )
        self.assertIn("incomplete", answer)

    def test_complete_run_carries_no_truncation_warning(self):
        (answer, _, _), _ = self._run([self._message("All done.")], max_iterations=2)
        self.assertNotIn("incomplete", answer)

    def test_state_is_reset_between_runs(self):
        """Findings must not leak from a previous run into this one's report."""
        ec2_agent.STATE.findings.append({"stale": True})
        (_, findings, _), _ = self._run([self._message("Done.")])
        self.assertEqual(findings, [])

    def test_request_is_configured_as_intended(self):
        _, client = self._run([self._message("Done.")], effort="low", max_iterations=7)
        kwargs = client.beta.messages.tool_runner.call_args.kwargs
        self.assertEqual(kwargs["model"], "claude-opus-5")
        self.assertEqual(kwargs["max_iterations"], 7)
        self.assertEqual(kwargs["output_config"], {"effort": "low"})
        self.assertEqual(kwargs["thinking"], {"type": "adaptive"})
        # The stable system prefix is cached; without this the tool schemas and
        # system prompt are re-billed at full rate on every run.
        self.assertEqual(kwargs["system"][0]["cache_control"], {"type": "ephemeral"})
        self.assertEqual(len(kwargs["tools"]), len(ec2_agent.TOOL_FUNCTIONS))

    def test_session_given_to_tools_is_guarded(self):
        """The agent must never hand its tools an unguarded session."""
        self._run([self._message("Done.")])
        ec2 = ec2_agent.STATE.session.client("ec2", region_name="ca-central-1")
        with self.assertRaises(ReadOnlyViolation):
            ec2.terminate_instances(InstanceIds=["i-0abc"])


class DemoAccountTest(unittest.TestCase):
    """The demo account must behave like AWS, or the demo misrepresents the tool."""

    def setUp(self):
        from demo_data import DemoSession, REGION

        ec2_agent.STATE = ec2_agent.AgentState(session=DemoSession(), default_region=REGION)

    def tearDown(self):
        ec2_agent.STATE = ec2_agent.AgentState()

    def test_needs_no_credentials_or_network(self):
        from demo_data import DemoSession

        self.assertNotIsInstance(DemoSession(), boto3.Session)

    def test_returns_every_page(self):
        self.assertEqual(len(json.loads(ec2_agent.list_instances())), 5)

    def test_state_filter_is_honoured(self):
        """A demo that ignores filters would show `--state running` doing nothing."""
        running = json.loads(ec2_agent.list_instances(states=["running"]))
        self.assertEqual({i["state"] for i in running}, {"running"})
        self.assertEqual(len(running), 4)

    def test_unattached_filter_is_honoured(self):
        volumes = json.loads(ec2_agent.list_volumes(unattached_only=True))
        self.assertEqual([v["volume_id"] for v in volumes], ["vol-0aaa111222333444"])

    def test_security_group_id_filter_is_honoured(self):
        groups = json.loads(ec2_agent.list_security_groups(group_ids=["sg-0a1b2c3d4e5f67890"]))
        self.assertEqual([g["group_name"] for g in groups], ["ssh-anywhere"])

    def test_idle_and_batch_instances_are_distinguishable(self):
        """The demo is only useful if a careless answer is visibly wrong: both
        instances have low average CPU and only one of them is idle."""
        idle = json.loads(ec2_agent.get_cpu_utilization("i-0f9e8d7c6b5a43210"))
        batch = json.loads(ec2_agent.get_cpu_utilization("i-01234abcd5678efab"))
        self.assertLess(idle["mean_of_daily_averages"], 1.0)
        self.assertLess(batch["mean_of_daily_averages"], 2.0)
        self.assertLess(idle["peak_cpu_percent"], 5.0)
        self.assertGreater(batch["peak_cpu_percent"], 50.0)

    def test_one_instance_is_deliberately_unmeasurable(self):
        result = ec2_agent.get_cpu_utilization("i-0deadbeef00112233")
        self.assertIn("Do not treat this as evidence that it is idle", result)

    def test_demo_account_contains_a_real_security_finding(self):
        groups = json.loads(ec2_agent.list_security_groups())
        wide_open_admin = [
            g["group_id"] for g in groups
            for r in g["inbound_rules"]
            if r["open_to_internet"] and r["from_port"] == 22
        ]
        self.assertEqual(wide_open_admin, ["sg-0a1b2c3d4e5f67890"])


class ToolSchemaTest(unittest.TestCase):
    def test_every_tool_is_documented_for_the_model(self):
        """Schemas are generated from signatures and docstrings, so an
        undocumented argument silently becomes an undescribed tool input."""
        from anthropic import beta_tool

        for fn in ec2_agent.TOOL_FUNCTIONS:
            with self.subTest(tool=fn.__name__):
                schema = beta_tool(fn).to_dict()
                self.assertTrue(schema["description"].strip())
                for name, prop in schema["input_schema"]["properties"].items():
                    self.assertIn("description", prop, f"{fn.__name__}.{name} is undescribed")


if __name__ == "__main__":
    unittest.main()
