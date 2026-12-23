"""
cli.py - Interfaccia a riga di comando di aws-security-audit.

Comandi:
  s3          bucket S3 pubblici e Block Public Access
  ec2         security group aperti a internet
  iam         utenti, access key, root, policy
  cloudtrail  analisi offline di file di log
  all         s3 + ec2 + iam (non cloudtrail: quello legge file, non l'account)

Usa solo chiamate di lettura ad AWS. Va usato solo sul tuo account o con autorizzazione.
"""

import argparse
import glob
import sys
from datetime import datetime, timezone

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from . import collectors
from .findings import SEVERITIES, SEVERITY_RANK
from .report import build_report, print_summary, write_html, write_json


def positive_int(text):
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{text}' is not a number")
    if value < 1:
        raise argparse.ArgumentTypeError("the value must be at least 1")
    return value


def build_parser():
    parser = argparse.ArgumentParser(
        prog="aws-security-audit",
        description="Read-only security audit of an AWS account (S3, EC2, IAM) and CloudTrail logs.",
        epilog="Use it only on accounts you own or are authorized to test.")
    parser.add_argument("command", choices=["s3", "ec2", "iam", "cloudtrail", "all"])
    parser.add_argument("logs", nargs="*", help="for 'cloudtrail': log files or globs (.json, .jsonl, .gz)")
    parser.add_argument("--profile", help="AWS profile from ~/.aws/credentials")
    parser.add_argument("--region", help="region for the EC2 check")
    parser.add_argument("--all-regions", action="store_true", help="check security groups in every region")
    parser.add_argument("--max-key-age", type=positive_int, default=90, help="days before an access key is old")
    parser.add_argument("--max-inactive", type=positive_int, default=90, help="days before a credential is stale")
    parser.add_argument("--min-severity", choices=SEVERITIES, default="INFO",
                        help="only show findings at this level or above")
    parser.add_argument("-o", "--output", metavar="FILE", help=".html gives a web page, anything else JSON")
    return parser


def needs_aws(command):
    return command in ("s3", "ec2", "iam", "all")


def run(args):
    """Restituisce (report, worst_rank). Solleva BotoCoreError/ClientError in caso di connessione fallita."""
    started = datetime.now(timezone.utc)
    now = started
    stats = {}
    findings, errors = [], []
    services, regions = [], []
    identity = {}

    if needs_aws(args.command):
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
        identity = session.client("sts").get_caller_identity()
        print(f"Auditing account {identity['Account']} as {identity['Arn']}\n")

        if args.command in ("s3", "all"):
            services.append("s3")
            stats["buckets"] = 0
            print("Checking S3...")
            findings += collectors.collect_s3(session, errors, stats)
        if args.command in ("ec2", "all"):
            services.append("ec2")
            stats["security_groups"] = 0
            regions = collectors.pick_regions(session, args.all_regions)
            if not regions:
                errors.append("ec2: no region set (use --region or --all-regions)")
            else:
                print(f"Checking security groups in {len(regions)} region(s)...")
                findings += collectors.collect_ec2(session, regions, errors, stats)
        if args.command in ("iam", "all"):
            services.append("iam")
            stats.update({"users": 0, "policies": 0})
            print("Checking IAM...")
            findings += collectors.collect_iam(session, errors, stats, now, args.max_key_age, args.max_inactive)
    else:  # cloudtrail
        services.append("cloudtrail")
        paths = []
        for pattern in args.logs:
            paths += sorted(glob.glob(pattern)) or [pattern]
        if not paths:
            raise ValueError("cloudtrail needs at least one log file or glob")
        print(f"Analyzing {len(paths)} CloudTrail log file(s)...")
        findings += collectors.collect_cloudtrail(paths, errors, stats)
        if stats["log_files"] == 0:
            # Nessun file leggibile: un report "Clean" sarebbe una bugia.
            raise ValueError("none of the CloudTrail log files could be read: " + errors[0])

    worst = max((SEVERITY_RANK[f.severity] for f in findings), default=-1)
    report = build_report(identity, services, findings, errors, stats, started,
                          datetime.now(timezone.utc), args.min_severity, regions)
    return report, worst


def main(argv=None):
    """Codici di uscita: 0 pulito, 1 trovato HIGH/CRITICAL, 2 errore di connessione o d'uso,
    3 nessun HIGH/CRITICAL ma alcuni controlli non sono riusciti (quindi "pulito" non e' certo)."""
    args = build_parser().parse_args(argv)
    try:
        report, worst = run(args)
    except (BotoCoreError, ClientError) as exc:
        print(f"Could not connect to AWS: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print()
    print_summary(report)
    if args.output:
        try:
            if args.output.lower().endswith(".html"):
                write_html(report, args.output)
            else:
                write_json(report, args.output)
        except OSError as exc:
            print(f"Error: cannot write {args.output}: {exc}", file=sys.stderr)
            return 2
        print(f"\nReport saved to {args.output}")
    if worst >= SEVERITY_RANK["HIGH"]:
        return 1
    return 3 if report["errors"] else 0
