"""Test di collector, report e CLI con client boto3 simulati e file CloudTrail reali."""

import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from botocore.exceptions import ClientError, NoCredentialsError

from aws_audit import cli, collectors
from aws_audit.findings import Finding
from aws_audit.report import build_report, write_html, write_json

ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
PUBLIC_ACL = {"Grants": [{"Grantee": {"Type": "Group", "URI": ALL_USERS}, "Permission": "READ"}]}
PRIVATE_ACL = {"Grants": []}
FULL_BLOCK = {"PublicAccessBlockConfiguration": {f: True for f in
              ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}}
HEADER = ("user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,"
          "password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,"
          "access_key_1_last_used_date,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date")


def client_error(code, operation="Op"):
    return ClientError({"Error": {"Code": code, "Message": "test"}}, operation)


def credential_csv():
    rows = [
        "<root_account>,arn:aws:iam::1:root,2024-01-01T00:00:00+00:00,not_supported,2024-06-01T00:00:00+00:00,"
        "not_supported,not_supported,false,false,N/A,N/A,false,N/A,N/A",
        "alice,arn:aws:iam::1:user/alice,2024-01-01T00:00:00+00:00,true,2026-12-16T00:00:00+00:00,"
        "2024-01-01T00:00:00+00:00,N/A,false,false,N/A,N/A,false,N/A,N/A",
    ]
    return (HEADER + "\n" + "\n".join(rows) + "\n").encode()


def fake_session():
    session = mock.MagicMock()
    session.region_name = "eu-west-1"
    sts = mock.MagicMock()
    sts.get_caller_identity.return_value = {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:user/t"}

    s3 = mock.MagicMock()
    s3.list_buckets.return_value = {"Buckets": [{"Name": "public-bucket"}, {"Name": "ok-bucket"}]}
    s3.get_bucket_acl.side_effect = lambda Bucket: PUBLIC_ACL if Bucket == "public-bucket" else PRIVATE_ACL
    s3.get_bucket_policy_status.side_effect = client_error("NoSuchBucketPolicy")
    s3.get_public_access_block.return_value = FULL_BLOCK

    s3control = mock.MagicMock()
    s3control.get_public_access_block.return_value = FULL_BLOCK

    ec2 = mock.MagicMock()
    ec2.get_paginator.return_value.paginate.return_value = [{"SecurityGroups": [
        {"GroupId": "sg-1", "GroupName": "bastion", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
             "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}]}]}]
    ec2.describe_regions.return_value = {"Regions": [{"RegionName": "eu-west-1"}]}

    iam = mock.MagicMock()
    iam.generate_credential_report.return_value = {"State": "COMPLETE"}
    iam.get_credential_report.return_value = {"Content": credential_csv()}
    iam.get_paginator.return_value.paginate.return_value = [{"Policies": [
        {"PolicyName": "Admin", "Arn": "arn:aws:iam::1:policy/Admin", "DefaultVersionId": "v1", "AttachmentCount": 1}]}]
    iam.get_policy_version.return_value = {"PolicyVersion": {"Document":
        {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}}

    clients = {"sts": sts, "s3": s3, "s3control": s3control, "ec2": ec2, "iam": iam}
    session.client.side_effect = lambda name, **kwargs: clients[name]
    return session


class ReportScopeTests(unittest.TestCase):
    """Chi confronta due report (secure-cloud-lab) deve poter vedere se lo scope era lo stesso."""

    def report(self, *argv):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch("aws_audit.cli.boto3.Session", return_value=fake_session()), \
                contextlib.redirect_stdout(io.StringIO()):
            path = os.path.join(folder, "r.json")
            cli.main([*argv, "-o", path])
            with open(path, encoding="utf-8") as handle:
                return json.load(handle)

    def test_regions_and_filter_are_recorded(self):
        data = self.report("all", "--region", "eu-west-1", "--min-severity", "HIGH")
        self.assertEqual((data["regions"], data["min_severity"]), (["eu-west-1"], "HIGH"))

    def test_no_region_for_global_services(self):
        data = self.report("s3")
        self.assertEqual((data["regions"], data["min_severity"]), ([], "INFO"))


class CollectorTests(unittest.TestCase):
    def test_s3(self):
        errors, stats = [], {"buckets": 0}
        findings = collectors.collect_s3(fake_session(), errors, stats)
        resources = {f.resource for f in findings}
        self.assertIn("public-bucket", resources)
        self.assertEqual(stats["buckets"], 2)
        self.assertEqual(errors, [])

    def test_s3_access_denied_recorded(self):
        session = fake_session()
        session.client("s3").get_bucket_acl.side_effect = client_error("AccessDenied")
        errors = []
        collectors.collect_s3(session, errors, {"buckets": 0})
        self.assertTrue(any("AccessDenied" in e for e in errors))

    def test_fetch_report_waits(self):
        iam = fake_session().client("iam")
        iam.generate_credential_report.side_effect = [{"State": "STARTED"}, {"State": "COMPLETE"}]
        waits = []
        text = collectors.fetch_credential_report(iam, [], sleep=waits.append)
        self.assertTrue(text.startswith("user,"))
        self.assertEqual(len(waits), 1)


class ReportTests(unittest.TestCase):
    def report(self, findings, errors=None):
        from datetime import datetime, timezone
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        return build_report({"Account": "1", "Arn": "a"}, ["s3"], findings, errors or [],
                            {"buckets": 1}, now, now)

    def test_html_escapes_untrusted(self):
        evil = '<script>alert(1)</script>'
        report = self.report([Finding("s3", evil, "HIGH", "t", "d", remediation="fix")], [evil])
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "r.html")
            write_html(report, path)
            with open(path, encoding="utf-8") as handle:
                page = handle.read()
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_json_roundtrip(self):
        report = self.report([Finding("ec2", "sg-1", "HIGH", "t", "d", "eu-west-1")])
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "r.json")
            write_json(report, path)
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(json.load(handle), report)

    def test_score_warns_on_errors(self):
        report = self.report([Finding("s3", "b", "HIGH", "t", "d")], ["s3:ListBuckets: AccessDenied"])
        self.assertEqual(report["risk_score"], 15)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            from aws_audit.report import print_summary
            print_summary(report)
        self.assertIn("may be too low", out.getvalue())


class CliTests(unittest.TestCase):
    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_all_command(self):
        with mock.patch("aws_audit.cli.boto3.Session", return_value=fake_session()), \
                tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "r.json")
            code, out, _err = self.run_main(["all", "--region", "eu-west-1", "-o", path])
            with open(path, encoding="utf-8") as handle:
                report = json.load(handle)
        self.assertEqual(code, 1)                       # ci sono HIGH/CRITICAL
        self.assertEqual(report["services"], ["s3", "ec2", "iam"])
        resources = {f["resource"] for f in report["findings"]}
        self.assertTrue({"public-bucket", "sg-1 (bastion)", "root account", "policy/Admin"} <= resources)

    def test_iam_only(self):
        with mock.patch("aws_audit.cli.boto3.Session", return_value=fake_session()):
            code, out, _err = self.run_main(["iam"])
        self.assertEqual(code, 1)
        self.assertIn("Root account has no MFA", out)

    def test_missing_credentials(self):
        with mock.patch("aws_audit.cli.boto3.Session", side_effect=NoCredentialsError()):
            code, _out, err = self.run_main(["s3"])
        self.assertEqual(code, 2)
        self.assertIn("Could not connect", err)

    def test_cloudtrail_command_needs_no_aws(self):
        events = {"Records": [
            {"eventTime": "t", "eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com",
             "sourceIPAddress": "1.2.3.4", "userIdentity": {"type": "IAMUser", "userName": "x"},
             "responseElements": {"ConsoleLogin": "Success"}, "additionalEventData": {"MFAUsed": "No"}}]}
        with tempfile.TemporaryDirectory() as folder:
            log = os.path.join(folder, "trail.json")
            with open(log, "w") as handle:
                json.dump(events, handle)
            out_path = os.path.join(folder, "r.json")
            code, out, _err = self.run_main(["cloudtrail", log, "-o", out_path])
            with open(out_path, encoding="utf-8") as handle:
                report = json.load(handle)
        self.assertEqual(code, 0)                       # solo MEDIUM
        self.assertEqual(report["services"], ["cloudtrail"])
        self.assertEqual(report["checked"]["log_files"], 1)
        self.assertIn("console-sign-in-without-mfa", {f["resource"] for f in report["findings"]})

    def test_cloudtrail_needs_a_file(self):
        code, _out, err = self.run_main(["cloudtrail"])
        self.assertEqual(code, 2)
        self.assertIn("at least one log file", err)

    def test_min_severity_hides_but_score_and_exit_stay(self):
        with mock.patch("aws_audit.cli.boto3.Session", return_value=fake_session()), \
                tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "r.json")
            code, _out, _err = self.run_main(["iam", "--min-severity", "CRITICAL", "-o", path])
            with open(path, encoding="utf-8") as handle:
                report = json.load(handle)
        self.assertEqual(code, 1)
        self.assertTrue(all(f["severity"] == "CRITICAL" for f in report["findings"]))
        self.assertGreater(report["risk_score"], 40)


class IncompleteRunTests(unittest.TestCase):
    """Se qualcosa non si e' potuto controllare, il codice di uscita lo deve dire."""

    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def write_trail(self, folder):
        path = os.path.join(folder, "trail.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"Records": [{"eventTime": "t", "eventName": "ListBuckets", "eventSource": "s3.amazonaws.com",
                                    "userIdentity": {"type": "IAMUser", "userName": "x"}}]}, handle)
        return path

    def test_no_readable_log_file_is_an_error(self):
        code, _out, err = self.run_main(["cloudtrail", "/nonexistent/trail.json"])
        self.assertEqual(code, 2)
        self.assertIn("none of the CloudTrail log files could be read", err)

    def test_partial_failure_without_high_exits_3(self):
        with tempfile.TemporaryDirectory() as folder:
            good = self.write_trail(folder)
            out_path = os.path.join(folder, "r.json")
            code, _out, _err = self.run_main(["cloudtrail", good, "/nonexistent/trail.json", "-o", out_path])
            with open(out_path, encoding="utf-8") as handle:
                report = json.load(handle)
        self.assertEqual(code, 3)
        self.assertEqual(report["checked"]["log_files"], 1)      # solo quello letto davvero
        self.assertEqual(len(report["errors"]), 1)

    def test_high_without_critical_exits_1(self):
        root_event = {"eventTime": "2026-12-17T10:00:00Z", "eventSource": "s3.amazonaws.com",
                      "eventName": "ListBuckets", "sourceIPAddress": "203.0.113.5",
                      "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"}}
        with tempfile.TemporaryDirectory() as folder:
            log = os.path.join(folder, "trail.json")
            with open(log, "w", encoding="utf-8") as handle:
                json.dump({"Records": [root_event]}, handle)
            out_path = os.path.join(folder, "r.json")
            code, _out, _err = self.run_main(["cloudtrail", log, "-o", out_path])
            with open(out_path, encoding="utf-8") as handle:
                severities = {f["severity"] for f in json.load(handle)["findings"]}
        self.assertEqual(severities, {"HIGH"})          # nessun CRITICAL: basta un HIGH per il codice 1
        self.assertEqual(code, 1)

    def test_clean_run_still_exits_0(self):
        with tempfile.TemporaryDirectory() as folder:
            code, _out, _err = self.run_main(["cloudtrail", self.write_trail(folder)])
        self.assertEqual(code, 0)


def unwritable_path(folder, name):
    """Un percorso dentro un FILE: nemmeno root puo' crearlo (NotADirectoryError)."""
    blocker = os.path.join(folder, "blocker")
    with open(blocker, "w") as handle:
        handle.write("x")
    return os.path.join(blocker, name)


class OutputErrorTests(unittest.TestCase):
    def test_unwritable_output(self):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            log = os.path.join(folder, "trail.json")
            with open(log, "w", encoding="utf-8") as handle:
                json.dump({"Records": []}, handle)
            for name in ("r.json", "r.html"):
                with self.subTest(name=name), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = cli.main(["cloudtrail", log, "-o", unwritable_path(folder, name)])
                self.assertEqual(code, 2)
        self.assertIn("cannot write", err.getvalue())


class TerminalInjectionTests(unittest.TestCase):
    """Campi CloudTrail come userAgent li sceglie chi chiama l'API: non vanno stampati crudi."""

    def test_summary_makes_control_characters_visible(self):
        finding = Finding("cloudtrail", "evil\x1b[2J\x1b]0;PWNED\x07", "MEDIUM", "Title\x1b[8m", "detail\x07")
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        report = build_report({}, ["cloudtrail"], [finding], ["err\x1b[2J"], {}, now, now)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            from aws_audit.report import print_summary
            print_summary(report)
        self.assertNotIn("\x1b", out.getvalue())
        self.assertNotIn("\x07", out.getvalue())
        self.assertIn("\\x1b", out.getvalue())

class NetworkErrorOnOneCheckTests(unittest.TestCase):
    """Un errore di rete su un solo controllo va annotato, non deve fermare tutto l'audit."""

    def test_s3control_unreachable_is_recorded(self):
        from botocore.exceptions import EndpointConnectionError
        session = mock.MagicMock()
        clients = {"sts": mock.MagicMock(), "s3control": mock.MagicMock(), "s3": mock.MagicMock()}
        clients["sts"].get_caller_identity.return_value = {"Account": "111122223333"}
        clients["s3control"].get_public_access_block.side_effect = EndpointConnectionError(endpoint_url="https://x")
        clients["s3"].list_buckets.return_value = {"Buckets": []}
        session.client.side_effect = lambda name, **kw: clients[name]
        errors, stats = [], {"buckets": 0}
        findings = collectors.collect_s3(session, errors, stats)
        self.assertEqual(findings, [])
        self.assertEqual(len(errors), 1)
        self.assertIn("EndpointConnectionError", errors[0])



if __name__ == "__main__":
    unittest.main()
