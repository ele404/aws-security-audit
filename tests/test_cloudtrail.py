"""Test dell'analisi CloudTrail: eventi scritti a mano secondo la documentazione."""

import gzip
import json
import os
import tempfile
import unittest

from aws_audit import checks_cloudtrail as ct


def event(name, source="iam.amazonaws.com", identity_type="IAMUser", user="alice",
          ip="203.0.113.5", time="2026-12-17T10:00:00Z", **extra):
    e = {"eventTime": time, "eventSource": source, "eventName": name, "sourceIPAddress": ip,
         "userIdentity": {"type": identity_type, "arn": f"arn:aws:iam::111122223333:user/{user}",
                          "userName": user, "accountId": "111122223333"}}
    if identity_type == "Root":
        e["userIdentity"] = {"type": "Root", "arn": "arn:aws:iam::111122223333:root", "accountId": "111122223333"}
    e.update(extra)
    return e


def console_login(result, mfa, identity_type="IAMUser", user="bob"):
    return event("ConsoleLogin", source="signin.amazonaws.com", identity_type=identity_type, user=user,
                 responseElements={"ConsoleLogin": result},
                 additionalEventData={"MFAUsed": mfa} if mfa is not None else {})


def ids(findings):
    return {f.resource: f for f in findings}


class ReadEventsTests(unittest.TestCase):
    def write(self, folder, name, content):
        path = os.path.join(folder, name)
        opener = gzip.open if name.endswith(".gz") else open
        with opener(path, "wt", encoding="utf-8") as handle:
            handle.write(content)
        return path

    def test_records_format(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.write(folder, "log.json", json.dumps({"Records": [event("CreateUser"), event("DeleteUser")]}))
            events, error = ct.read_events(path)
        self.assertEqual(len(events), 2)
        self.assertIsNone(error)

    def test_json_lines_format(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.write(folder, "log.jsonl",
                              json.dumps(event("CreateUser")) + "\n\n" + json.dumps(event("DeleteUser")) + "\n")
            events, error = ct.read_events(path)
        self.assertEqual(len(events), 2)
        self.assertIsNone(error)                        # le righe vuote non contano come errori

    def test_gzip(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.write(folder, "log.json.gz", json.dumps({"Records": [event("CreateUser")]}))
            events, error = ct.read_events(path)
        self.assertEqual(len(events), 1)
        self.assertIsNone(error)

    def test_invalid_json_records(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.write(folder, "bad.json", '{"Records": not valid}')
            events, error = ct.read_events(path)
        self.assertEqual(events, [])
        self.assertIn("invalid JSON", error)

    def test_json_lines_with_some_bad_lines(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.write(folder, "log.jsonl", json.dumps(event("CreateUser")) + "\nnot json\n")
            events, error = ct.read_events(path)
        self.assertEqual(len(events), 1)
        self.assertIn("skipped 1", error)

    def test_missing_file(self):
        events, error = ct.read_events("/nonexistent/log.json")
        self.assertEqual(events, [])
        self.assertIn("cannot read", error)


class EventReadingTests(unittest.TestCase):
    def test_actor(self):
        self.assertEqual(ct.actor(event("X", identity_type="Root")), "root")
        self.assertEqual(ct.actor(event("X", user="carol")), "arn:aws:iam::111122223333:user/carol")

    def test_console_helpers(self):
        login = console_login("Success", "No")
        self.assertTrue(ct.is_console_login(login))
        self.assertEqual(ct.login_result(login), "Success")
        self.assertFalse(ct.mfa_used(login))
        self.assertTrue(ct.mfa_used(console_login("Success", "Yes")))
        self.assertIsNone(ct.mfa_used(console_login("Success", None)))


class AnalyzeTests(unittest.TestCase):
    def test_root_usage(self):
        findings, stats = ct.analyze_events([event("RunInstances", identity_type="Root"),
                                             event("DescribeInstances", identity_type="Root")])
        self.assertEqual(stats["root_events"], 2)
        found = ids(findings)
        self.assertIn("root-account-activity", found)
        self.assertEqual(found["root-account-activity"].severity, "HIGH")
        self.assertIn("2 event(s)", found["root-account-activity"].detail)

    def test_failed_and_nomfa_logins(self):
        events = [console_login("Failure", "No"), console_login("Failure", "No"),
                  console_login("Success", "No"), console_login("Success", "Yes")]
        findings, stats = ct.analyze_events(events)
        self.assertEqual((stats["failed_logins"], stats["logins_without_mfa"]), (2, 1))
        found = ids(findings)
        self.assertEqual(found["failed-console-sign-ins"].severity, "MEDIUM")
        self.assertEqual(found["console-sign-in-without-mfa"].severity, "MEDIUM")

    def test_root_login_without_mfa_counts_as_both(self):
        findings, stats = ct.analyze_events([console_login("Success", "No", identity_type="Root")])
        self.assertEqual((stats["root_events"], stats["logins_without_mfa"]), (1, 1))

    def test_logging_disabled_is_high(self):
        findings = ct.analyze_events([event("StopLogging", source="cloudtrail.amazonaws.com")])[0]
        self.assertEqual(ids(findings)["cloudtrail-logging-changed"].severity, "HIGH")

    def test_admin_policy_attached(self):
        e = event("AttachUserPolicy",
                  requestParameters={"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess", "userName": "x"})
        findings = ct.analyze_events([e])[0]
        self.assertEqual(ids(findings)["administrator-policy-attached"].severity, "HIGH")

    def test_non_admin_policy_not_flagged_as_admin(self):
        e = event("AttachUserPolicy",
                  requestParameters={"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess", "userName": "x"})
        findings = ids(ct.analyze_events([e])[0])
        self.assertNotIn("administrator-policy-attached", findings)
        self.assertIn("iam-permissions-changed", findings)   # ma resta un cambiamento IAM

    def test_access_key_creation(self):
        findings = ids(ct.analyze_events([event("CreateAccessKey")])[0])
        self.assertEqual(findings["access-keys-created"].severity, "LOW")

    def test_security_group_and_s3_changes(self):
        events = [event("AuthorizeSecurityGroupIngress", source="ec2.amazonaws.com"),
                  event("PutBucketPolicy", source="s3.amazonaws.com")]
        findings = ids(ct.analyze_events(events)[0])
        self.assertIn("security-group-rules-changed", findings)
        self.assertIn("s3-bucket-policy-or-acl-changed", findings)

    def test_clean_log(self):
        findings, stats = ct.analyze_events([event("DescribeInstances"), event("GetObject")])
        self.assertEqual(findings, [])
        self.assertEqual(stats["events"], 2)

    def test_evidence_has_time_and_actor(self):
        findings = ct.analyze_events([event("RunInstances", identity_type="Root", time="2026-12-17T09:00:00Z")])[0]
        self.assertIn("2026-12-17T09:00:00Z", findings[0].evidence)
        self.assertIn("root", findings[0].evidence)

    def test_non_dict_events_are_skipped(self):
        findings, stats = ct.analyze_events(["not a dict", None, event("CreateAccessKey")])
        self.assertEqual(stats["events"], 1)


class NotCloudTrailTests(unittest.TestCase):
    """Un file JSON valido che non e' CloudTrail non deve diventare un "Clean" silenzioso."""

    def write(self, folder, name, content):
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return path

    def test_json_object_without_records(self):
        with tempfile.TemporaryDirectory() as folder:
            events, error = ct.read_events(self.write(folder, "x.json", '{"hosts": "nope"}'))
        self.assertEqual(events, [])
        self.assertIn("no CloudTrail events", error)

    def test_json_lines_without_events(self):
        with tempfile.TemporaryDirectory() as folder:
            events, error = ct.read_events(self.write(folder, "x.jsonl", '{"a": 1}\n[1, 2]\n'))
        self.assertEqual(events, [])
        self.assertIsNotNone(error)

    def test_pretty_printed_records_after_other_keys(self):
        data = {"note": "x" * 300, "Records": [event("CreateUser")]}
        with tempfile.TemporaryDirectory() as folder:
            events, error = ct.read_events(self.write(folder, "x.json", json.dumps(data, indent=2)))
        self.assertEqual(len(events), 1)
        self.assertIsNone(error)

    def test_single_event_object(self):
        with tempfile.TemporaryDirectory() as folder:
            events, error = ct.read_events(self.write(folder, "x.json", json.dumps(event("CreateUser"))))
        self.assertEqual(len(events), 1)
        self.assertIsNone(error)

    def test_empty_records_is_valid_not_an_error(self):
        with tempfile.TemporaryDirectory() as folder:
            events, error = ct.read_events(self.write(folder, "x.json", '{"Records": []}'))
        self.assertEqual((events, error), ([], None))


if __name__ == "__main__":
    unittest.main()
