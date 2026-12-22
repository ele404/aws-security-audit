"""Test delle regole S3, EC2 e IAM (nessuna chiamata ad AWS)."""

import unittest
from datetime import datetime, timedelta, timezone

from aws_audit import checks_ec2, checks_iam, checks_s3
from aws_audit.findings import (
    Finding, count_by_severity, filter_findings, risk_rating, risk_score, score_by_resource,
)

NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)


def days_ago(days):
    return (NOW - timedelta(days=days)).isoformat()


# ----------------------------------------------------------------- findings

class FindingHelpersTests(unittest.TestCase):
    def f(self, severity, service="iam", resource="x"):
        return Finding(service, resource, severity, "t", "d")

    def test_score_weights_and_cap(self):
        self.assertEqual(risk_score([self.f("CRITICAL"), self.f("HIGH"), self.f("LOW"), self.f("INFO")]), 56)
        self.assertEqual(risk_score([self.f("CRITICAL")] * 5), 100)
        self.assertEqual(risk_score([]), 0)

    def test_rating(self):
        self.assertEqual([risk_rating(s) for s in (0, 1, 15, 40, 70)],
                         ["Clean", "Low", "Moderate", "High", "Critical"])

    def test_filter_and_count(self):
        findings = [self.f("INFO"), self.f("LOW"), self.f("HIGH"), self.f("CRITICAL")]
        self.assertEqual(len(filter_findings(findings, "HIGH")), 2)
        self.assertEqual(count_by_severity(findings)["MEDIUM"], 0)

    def test_score_by_resource_ignores_zero(self):
        findings = [self.f("HIGH", "s3", "a"), self.f("INFO", "s3", "b"), self.f("LOW", "ec2", "a")]
        self.assertEqual(score_by_resource(findings), [("s3:a", 15), ("ec2:a", 1)])


# ----------------------------------------------------------------- EC2

def sg(rules, group_id="sg-1", name="web"):
    return {"GroupId": group_id, "GroupName": name, "IpPermissions": rules}


def tcp(start, end, cidr="0.0.0.0/0"):
    return {"IpProtocol": "tcp", "FromPort": start, "ToPort": end,
            "IpRanges": [{"CidrIp": cidr}], "Ipv6Ranges": []}


class Ec2Tests(unittest.TestCase):
    def test_ssh_open_is_high_with_region(self):
        findings = checks_ec2.check_security_group(sg([tcp(22, 22)]), "eu-west-1")
        self.assertEqual((findings[0].severity, findings[0].region), ("HIGH", "eu-west-1"))
        self.assertIn("22 (SSH)", findings[0].detail)

    def test_private_source_ignored(self):
        self.assertEqual(checks_ec2.check_security_group(sg([tcp(22, 22, "10.0.0.0/8")]), "r"), [])

    def test_web_ports_ignored_but_range_flagged(self):
        self.assertEqual(checks_ec2.check_security_group(sg([tcp(443, 443)]), "r"), [])
        self.assertEqual(checks_ec2.check_security_group(sg([tcp(80, 443)]), "r")[0].severity, "MEDIUM")

    def test_all_traffic_and_all_ports_critical(self):
        allrule = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}
        self.assertEqual(checks_ec2.check_security_group(sg([allrule]), "r")[0].severity, "CRITICAL")
        self.assertEqual(checks_ec2.check_security_group(sg([tcp(0, 65535)]), "r")[0].severity, "CRITICAL")

    def test_ipv6(self):
        rule = {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389,
                "IpRanges": [], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}
        findings = checks_ec2.check_security_group(sg([rule]), "r")
        self.assertEqual(findings[0].severity, "HIGH")
        self.assertIn("::/0", findings[0].detail)


# ----------------------------------------------------------------- S3

class S3Tests(unittest.TestCase):
    ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"

    def acl(self, permission):
        return {"Grants": [{"Grantee": {"Type": "Group", "URI": self.ALL_USERS}, "Permission": permission}]}

    def test_public_read_high_write_critical(self):
        self.assertEqual(checks_s3.check_bucket_acl("b", self.acl("READ"))[0].severity, "HIGH")
        self.assertEqual(checks_s3.check_bucket_acl("b", self.acl("WRITE"))[0].severity, "CRITICAL")

    def test_private_acl_clean(self):
        acl = {"Grants": [{"Grantee": {"Type": "CanonicalUser", "ID": "x"}, "Permission": "FULL_CONTROL"}]}
        self.assertEqual(checks_s3.check_bucket_acl("b", acl), [])

    def test_policy_status(self):
        self.assertEqual(checks_s3.check_bucket_policy_status("b", False), [])
        self.assertEqual(checks_s3.check_bucket_policy_status("b", True)[0].severity, "HIGH")

    def test_public_access_block(self):
        self.assertEqual(checks_s3.check_public_access_block("b", None)[0].severity, "MEDIUM")
        full = {f: True for f in checks_s3.PUBLIC_ACCESS_BLOCK_FLAGS}
        self.assertEqual(checks_s3.check_public_access_block("b", full), [])
        partial = dict(full, BlockPublicPolicy=False)
        self.assertIn("BlockPublicPolicy", checks_s3.check_public_access_block("b", partial)[0].detail)

    def test_account_level(self):
        self.assertEqual(checks_s3.check_account_public_access_block(None)[0].resource, "account")
        full = {f: True for f in checks_s3.PUBLIC_ACCESS_BLOCK_FLAGS}
        self.assertEqual(checks_s3.check_account_public_access_block(full), [])


# ----------------------------------------------------------------- IAM

def row(**overrides):
    base = {"user": "alice", "user_creation_time": days_ago(400), "password_enabled": "true",
            "password_last_used": days_ago(2), "mfa_active": "true",
            "access_key_1_active": "false", "access_key_1_last_rotated": "N/A",
            "access_key_1_last_used_date": "N/A", "access_key_2_active": "false",
            "access_key_2_last_rotated": "N/A", "access_key_2_last_used_date": "N/A"}
    base.update(overrides)
    return base


def root_row(**overrides):
    base = {"user": "<root_account>", "password_enabled": "not_supported",
            "password_last_used": days_ago(300)}
    base.update(overrides)
    return row(**base)


def titles(findings):
    return [f.title for f in findings]


class IamUserTests(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(checks_iam.check_credential_row(row(), NOW), [])

    def test_no_mfa_high(self):
        self.assertEqual(checks_iam.check_credential_row(row(mfa_active="false"), NOW)[0].severity, "HIGH")

    def test_old_key(self):
        r = row(access_key_1_active="true", access_key_1_last_rotated=days_ago(120),
                access_key_1_last_used_date=days_ago(1))
        self.assertEqual(titles(checks_iam.check_credential_row(r, NOW)), ["Access key 1 older than 90 days"])

    def test_never_used_old_key_low(self):
        r = row(access_key_1_active="true", access_key_1_last_rotated=days_ago(60))
        self.assertEqual(checks_iam.check_credential_row(r, NOW)[0].severity, "LOW")

    def test_new_never_used_key_ok(self):
        r = row(access_key_1_active="true", access_key_1_last_rotated=days_ago(3))
        self.assertEqual(checks_iam.check_credential_row(r, NOW), [])


class IamRootTests(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(checks_iam.check_credential_row(root_row(), NOW), [])

    def test_no_mfa_critical(self):
        self.assertEqual(checks_iam.check_credential_row(root_row(mfa_active="false"), NOW)[0].severity, "CRITICAL")

    def test_keys_critical(self):
        f = checks_iam.check_credential_row(root_row(access_key_1_active="true"), NOW)
        self.assertEqual(titles(f), ["Root account has active access keys"])

    def test_recent_use(self):
        f = checks_iam.check_credential_row(root_row(password_last_used=days_ago(3)), NOW)
        self.assertEqual(titles(f), ["Root account used recently"])


class IamPolicyTests(unittest.TestCase):
    def policy(self, *statements):
        return {"Statement": list(statements)}

    def test_admin_critical(self):
        doc = self.policy({"Effect": "Allow", "Action": "*", "Resource": "*"})
        self.assertEqual(checks_iam.check_policy_document("Admin", doc)[0].severity, "CRITICAL")

    def test_unattached_lowered(self):
        doc = self.policy({"Effect": "Allow", "Action": "*", "Resource": "*"})
        self.assertEqual(checks_iam.check_policy_document("A", doc, 0)[0].severity, "HIGH")

    def test_iam_wildcard_high(self):
        doc = self.policy({"Effect": "Allow", "Action": "IAM:*", "Resource": "*"})
        self.assertEqual(checks_iam.check_policy_document("p", doc)[0].severity, "HIGH")

    def test_service_wildcard_medium(self):
        doc = self.policy({"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"})
        self.assertEqual(checks_iam.check_policy_document("p", doc)[0].severity, "MEDIUM")

    def test_specific_action_clean(self):
        doc = self.policy({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"})
        self.assertEqual(checks_iam.check_policy_document("p", doc), [])

    def test_deny_ignored(self):
        doc = self.policy({"Effect": "Deny", "Action": "*", "Resource": "*"})
        self.assertEqual(checks_iam.check_policy_document("p", doc), [])

    def test_url_encoded_document(self):
        text = "%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22%2A%22%2C%22Resource%22%3A%22%2A%22%7D%5D%7D"
        self.assertEqual(len(checks_iam.check_policy_document("p", text)), 1)

    def test_condition_noted(self):
        doc = self.policy({"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": {"Bool": {}}})
        self.assertIn("Condition", checks_iam.check_policy_document("p", doc)[0].detail)

class PublicAccessBlockTitleTests(unittest.TestCase):
    """Tutto spento e acceso a meta' sono cose diverse: il titolo deve dirlo giusto."""

    OFF = {"BlockPublicAcls": False, "IgnorePublicAcls": False, "BlockPublicPolicy": False, "RestrictPublicBuckets": False}

    def test_bucket_all_off(self):
        [finding] = checks_s3.check_public_access_block("b", self.OFF)
        self.assertEqual(finding.title, "Public access block turned off")

    def test_bucket_partly_on(self):
        [finding] = checks_s3.check_public_access_block("b", dict(self.OFF, BlockPublicAcls=True))
        self.assertEqual(finding.title, "Public access block only partly enabled")

    def test_account_all_off_is_like_missing(self):
        [finding] = checks_s3.check_account_public_access_block(self.OFF)
        self.assertEqual((finding.severity, finding.title), ("MEDIUM", "No account-level Block Public Access"))



if __name__ == "__main__":
    unittest.main()
