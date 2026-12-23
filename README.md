# aws-security-audit

A read-only security audit of an AWS account, in one Python package. It checks S3 buckets, EC2 security groups and IAM, gives the account a risk score, and separately analyses CloudTrail log files offline. It replaces two earlier tools of mine (an S3/security-group auditor and an IAM auditor), merged so the shared parts are written once.

> **Read-only.** The AWS checks call only `List`/`Get`/`Describe` APIs (plus `GenerateCredentialReport`, which just asks AWS to build a snapshot). Nothing is created or changed. Use it only on accounts you own or are authorized to test.

It is a learning project, not a replacement for Prowler, ScoutSuite or AWS Security Hub, which check far more. It is small enough to read in an afternoon, and every finding says how to fix it.

## What it checks

| Command | Area | Looks for |
|---|---|---|
| `s3` | S3 | Public bucket ACLs and policies; Block Public Access missing at bucket and account level |
| `ec2` | Security groups | Ports open to `0.0.0.0/0` or `::/0`, with sensitive ports (SSH, RDP, databases) flagged higher |
| `iam` | IAM | Users without MFA; old, unused or never-used access keys; root MFA and root keys; customer policies with `*` |
| `cloudtrail` | Logs (offline) | Root usage, console sign-ins without MFA or failed, admin policy grants, logging turned off, IAM/security-group/S3 changes |
| `all` | S3 + EC2 + IAM | Everything except CloudTrail (which reads files, not the live account) |

Severity is one of `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`. The levels and the score weights are my own judgment, not an official scale.

## Requirements

- Python 3.9 or newer (CI runs 3.9 and 3.13)
- `boto3` (`pip install -r requirements.txt`)
- For the live checks: AWS credentials with a few read permissions ([docs/iam-policy.md](docs/iam-policy.md))
- For `cloudtrail`: just the log files; no credentials needed

```
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Run it as a module from the repository root:

```
python3 -m aws_audit all --profile audit --region eu-west-1
python3 -m aws_audit s3 --profile audit -o report.html
python3 -m aws_audit iam --profile audit --max-key-age 60
python3 -m aws_audit ec2 --profile audit --all-regions --min-severity HIGH
python3 -m aws_audit cloudtrail logs/*.json.gz -o trail.json
```

| Option | Description |
|---|---|
| `--profile NAME` | AWS profile from `~/.aws/credentials` |
| `--region REGION` | Region for the EC2 check |
| `--all-regions` | Check security groups in every enabled region |
| `--max-key-age DAYS` | Age before an access key is "old" (default 90) |
| `--max-inactive DAYS` | Days before a credential is "stale" (default 90) |
| `--min-severity LEVEL` | Only show findings at this level or above |
| `-o FILE` | Save a report: `.html` gives a web page, anything else JSON |

Exit codes: `0` nothing HIGH or CRITICAL, `1` something was found, `2` could not connect or a usage error, `3` nothing HIGH or CRITICAL but some checks could not run (so "clean" is not certain: read the errors at the end of the output). The exit code and the score use all findings, even those hidden by `--min-severity`.

## CloudTrail analysis

`cloudtrail` reads log files and looks for noteworthy events. It accepts the S3 log format (a JSON object with a `Records` array), JSON Lines (one event per line), and `.gz` files. It needs no AWS access, so you can practise with example logs:

```
$ python3 -m aws_audit cloudtrail examples/sample-trail.json
[HIGH    ] cloudtrail       root-account-activity
             Root account activity: The root account was used... (1 event(s), actors: root).
[HIGH    ] cloudtrail       cloudtrail-logging-changed
             CloudTrail logging changed: Events that stop or change CloudTrail logging... (1 event(s)...).
[MEDIUM  ] cloudtrail       failed-console-sign-ins
             Failed console sign-ins... (2 event(s)...).
...
Risk score: 56/100 (High)
```

The field names (`eventSource`, `eventName`, `responseElements.ConsoleLogin`, `additionalEventData.MFAUsed`, `userIdentity.type`) follow the CloudTrail documentation. The example in `examples/` is made-up data.

Analysing old logs is not real-time monitoring: it finds traces after the fact, or lets you practise. For live alerting, AWS has CloudWatch alarms and GuardDuty.

## Report

Terminal output always. With `-o`, a JSON report (every finding with service, resource, severity, detail and remediation, plus the services, regions and severity filter used, so that two reports can be checked for the same scope before comparing them) or, for a `.html` name, a web page. The report lists the five highest-risk resources so you know where to start.

## Example (live checks, made-up data)

```
$ python3 -m aws_audit all --profile audit --region eu-west-1
Auditing account 111122223333 as arn:aws:iam::111122223333:user/audit

Checking S3...
Checking security groups in 1 region(s)...
Checking IAM...

Checked: 3 buckets, 5 security_groups, 4 users, 2 policies

[CRITICAL] iam              root account
             Root account has no MFA: The root user has no MFA device.
[HIGH    ] s3               public-assets
             Bucket ACL grants public access: Everyone (anonymous) has READ on the bucket ACL.
[HIGH    ] ec2/eu-west-1    sg-0a1b2c3d (bastion)
             Sensitive port open to the internet: TCP 22 is allowed from 0.0.0.0/0. Includes: 22 (SSH).
...
Risk score: 100/100 (Critical)
```

## Tests

```
pip install -r requirements.txt
python3 -m unittest -v
```

84 tests, no AWS account and no network. boto3 is mocked, CloudTrail events are written by hand from the documented format, and the HTML report is checked for escaping. They run on Python 3.9 to 3.14, and also with boto3 1.28.0, the oldest version `requirements.txt` allows. I also broke the checks on purpose (MFA and root detection, the admin-policy filter, IPv6 rules, exit codes, output escaping) to confirm the tests notice.

Beyond the mocks, the whole tool has been run against [moto](https://github.com/getmoto/moto), an emulator of the AWS APIs, with the real boto3: an account set up badly on purpose (public bucket, SSH and IPv6 open to the world, a `*:*` policy, a console user without MFA) produced exactly the expected findings, and every API call the tool makes was accepted. An emulator is still not AWS: run the tool against a test account too.

## Layout

```
aws_audit/
  findings.py        shared Finding, severities, score
  checks_s3.py       S3 rules          (no AWS calls)
  checks_ec2.py      security group rules
  checks_iam.py      IAM rules
  checks_cloudtrail.py  CloudTrail analysis
  collectors.py      the boto3 calls
  report.py          terminal, JSON, HTML
  cli.py, __main__.py
```

Rules are kept apart from the AWS calls so they can be tested with plain dictionaries. More in [docs/how-it-works.md](docs/how-it-works.md).

## Limitations

- S3: object ACLs are not checked, only bucket ACLs. Bucket policies are judged by AWS's `IsPublic`, not parsed.
- EC2: unattached security groups are still reported; the tool does not check whether an instance has a public IP.
- IAM: inline policies and role trust policies are not checked yet; AWS-managed policies are not examined.
- CloudTrail: it reads what you give it. It does not fetch logs, follow digests, or verify log integrity, and a gap in the logs is invisible to it.
- The score is for comparing two runs of the same account, not different accounts.

## Safety

- Read-only, as above. Use a read-only IAM user or role, not an admin.
- Reports and CloudTrail logs contain your account ID and resource names. Save them outside this checkout (`-o ~/audits/before.json`). The `.gitignore` covers JSON, HTML and log files with any name, in any folder, but it is a safety net: it does not see a file added with `git add -f`. Never commit credentials.

## License

MIT, see [LICENSE](LICENSE). Provided as is, without warranty.
