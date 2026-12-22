"""
collectors.py - Le chiamate ad AWS (boto3). Tengono separate la rete dalle regole.

Ogni funzione raccoglie dati con chiamate di sola lettura e li passa alle regole
dei moduli checks_*. Un errore su una singola risorsa viene annotato in `errors`
e la raccolta continua.
"""

import time

from botocore.exceptions import BotoCoreError, ClientError

from . import checks_cloudtrail, checks_ec2, checks_iam, checks_s3


def error_code(exc):
    if isinstance(exc, ClientError):
        return exc.response.get("Error", {}).get("Code", "Unknown")
    return exc.__class__.__name__       # es. EndpointConnectionError, ReadTimeoutError


def describe_error(action, exc):
    return f"{action}: {error_code(exc)}"


# ---------------------------------------------------------------------------
# S3
# ---------------------------------------------------------------------------

def collect_s3(session, errors, stats):
    """Controlla tutti i bucket piu' il Block Public Access a livello di account."""
    findings = []
    s3 = session.client("s3")

    try:
        account_id = session.client("sts").get_caller_identity()["Account"]
    except (ClientError, BotoCoreError):
        account_id = None

    # Block Public Access a livello di account (API su s3control, serve l'account id)
    if account_id:
        try:
            control = session.client("s3control")
            config = control.get_public_access_block(AccountId=account_id)["PublicAccessBlockConfiguration"]
            findings += checks_s3.check_account_public_access_block(config)
        except (ClientError, BotoCoreError) as exc:
            if error_code(exc) == "NoSuchPublicAccessBlockConfiguration":
                findings += checks_s3.check_account_public_access_block(None)
            else:
                errors.append(describe_error("s3control:GetPublicAccessBlock", exc))

    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except (ClientError, BotoCoreError) as exc:
        errors.append(describe_error("s3:ListAllMyBuckets", exc))
        return findings

    for bucket in buckets:
        name = bucket["Name"]
        stats["buckets"] += 1
        try:
            findings += checks_s3.check_bucket_acl(name, s3.get_bucket_acl(Bucket=name))
        except (ClientError, BotoCoreError) as exc:
            errors.append(describe_error(f"s3:GetBucketAcl on {name}", exc))
        try:
            status = s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]
            findings += checks_s3.check_bucket_policy_status(name, status.get("IsPublic", False))
        except (ClientError, BotoCoreError) as exc:
            if error_code(exc) != "NoSuchBucketPolicy":
                errors.append(describe_error(f"s3:GetBucketPolicyStatus on {name}", exc))
        try:
            response = s3.get_public_access_block(Bucket=name)
            findings += checks_s3.check_public_access_block(name, response["PublicAccessBlockConfiguration"])
        except (ClientError, BotoCoreError) as exc:
            if error_code(exc) == "NoSuchPublicAccessBlockConfiguration":
                findings += checks_s3.check_public_access_block(name, None)
            else:
                errors.append(describe_error(f"s3:GetBucketPublicAccessBlock on {name}", exc))
    return findings


# ---------------------------------------------------------------------------
# EC2 (security group)
# ---------------------------------------------------------------------------

def pick_regions(session, all_regions):
    if all_regions:
        ec2 = session.client("ec2", region_name=session.region_name or "us-east-1")
        return sorted(r["RegionName"] for r in ec2.describe_regions()["Regions"])
    if session.region_name:
        return [session.region_name]
    return []


def collect_ec2(session, regions, errors, stats):
    findings = []
    for region in regions:
        ec2 = session.client("ec2", region_name=region)
        try:
            paginator = ec2.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                for group in page.get("SecurityGroups", []):
                    stats["security_groups"] += 1
                    findings += checks_ec2.check_security_group(group, region)
        except (ClientError, BotoCoreError) as exc:
            errors.append(describe_error(f"ec2:DescribeSecurityGroups in {region}", exc))
    return findings


# ---------------------------------------------------------------------------
# IAM
# ---------------------------------------------------------------------------

def fetch_credential_report(iam, errors, attempts=10, delay=2.0, sleep=time.sleep):
    try:
        for _ in range(attempts):
            if iam.generate_credential_report().get("State") == "COMPLETE":
                break
            sleep(delay)
        else:
            errors.append(f"iam:GenerateCredentialReport: report not ready after {attempts} attempts")
            return None
        content = iam.get_credential_report()["Content"]
    except (ClientError, BotoCoreError) as exc:
        errors.append(describe_error("iam:GetCredentialReport", exc))
        return None
    return content.decode("utf-8") if isinstance(content, bytes) else content


def collect_iam(session, errors, stats, now, max_key_age, max_inactive, check_policies=True):
    findings = []
    iam = session.client("iam")

    csv_text = fetch_credential_report(iam, errors)
    if csv_text:
        rows = checks_iam.parse_credential_report(csv_text)
        stats["users"] = sum(1 for row in rows if row.get("user") != checks_iam.ROOT_USER)
        for row in rows:
            findings += checks_iam.check_credential_row(row, now, max_key_age, max_inactive)

    if check_policies:
        try:
            paginator = iam.get_paginator("list_policies")
            for page in paginator.paginate(Scope="Local"):
                for policy in page.get("Policies", []):
                    stats["policies"] += 1
                    try:
                        version = iam.get_policy_version(PolicyArn=policy["Arn"],
                                                         VersionId=policy["DefaultVersionId"])
                        document = version["PolicyVersion"]["Document"]
                    except (ClientError, BotoCoreError) as exc:
                        errors.append(describe_error(f"iam:GetPolicyVersion on {policy['PolicyName']}", exc))
                        continue
                    findings += checks_iam.check_policy_document(policy["PolicyName"], document,
                                                                policy.get("AttachmentCount", 0))
        except (ClientError, BotoCoreError) as exc:
            errors.append(describe_error("iam:ListPolicies", exc))
    return findings


# ---------------------------------------------------------------------------
# CloudTrail (file locali, nessuna chiamata di rete)
# ---------------------------------------------------------------------------

def collect_cloudtrail(paths, errors, stats):
    all_events, readable = [], 0
    for path in paths:
        events, error = checks_cloudtrail.read_events(path)
        if error:
            errors.append(error)
        if events or not error:              # letto davvero (anche se vuoto ma valido)
            readable += 1
        all_events += events
    findings, ct_stats = checks_cloudtrail.analyze_events(all_events)
    stats.update(ct_stats)
    stats["log_files"] = readable            # solo i file letti, non quelli passati
    return findings
