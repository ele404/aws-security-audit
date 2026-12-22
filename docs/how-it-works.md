# How it works

## Why one package instead of two scripts

This replaces an S3/security-group auditor and an IAM auditor I wrote separately. They had grown a copy each of the same `Finding` class, the same severity levels, and the same report code. Merging them means one definition of each, and a shared report that handles all four services. The price is a package instead of a single file, which is the right trade once there is this much shared code.

## Structure

| File | Responsibility | AWS calls? |
|---|---|---|
| `findings.py` | The `Finding` type, severities, weights, score, sort/filter | no |
| `checks_s3.py`, `checks_ec2.py`, `checks_iam.py`, `checks_cloudtrail.py` | The rules | no |
| `collectors.py` | The boto3 calls, feeding data to the rules | yes |
| `report.py` | Terminal, JSON and HTML output | no |
| `cli.py`, `__main__.py` | Argument parsing and the top-level flow | no |

The rules take plain dictionaries shaped like the AWS responses, so they are tested with hand-written data and no account. `collectors.py` is the only place that talks to AWS, and every call that can fail is wrapped: a failure is recorded and the scan continues.

## The flow

1. `sts:GetCallerIdentity` confirms the credentials and shows which account is being audited.
2. Each requested service is collected and its rules run.
3. Findings are scored, sorted and printed; optionally saved.

For `iam`, the credential report is downloaded once (a single CSV with a row per user and one for root) instead of many per-user calls. For `ec2`, the regions come from `--region` or `--all-regions`.

## CloudTrail

`cloudtrail` is different: it reads files, not the live account, so it needs no credentials.

`read_events()` accepts the S3 log format (a `{"Records": [...]}` object) and JSON Lines (one event per line), transparently through `.gz`. `analyze_events()` walks the events once and groups them: instead of one finding per event, it emits one finding per *kind* of event, with a count and a few examples, so a large log does not produce thousands of rows.

What it looks at, and the exact fields (from the CloudTrail documentation):

| Finding | How it is detected |
|---|---|
| Root activity | `userIdentity.type == "Root"` |
| Failed console sign-in | `eventName == "ConsoleLogin"`, `responseElements.ConsoleLogin == "Failure"` |
| Console sign-in without MFA | `ConsoleLogin == "Success"` and `additionalEventData.MFAUsed == "No"` |
| Logging changed | `eventName` in StopLogging, DeleteTrail, UpdateTrail, PutEventSelectors |
| Admin policy attached | an `Attach*Policy` event whose `requestParameters.policyArn` is an AWS admin policy |
| Access keys created, IAM/SG/S3 changes | the matching `eventName`s |

`additionalEventData.MFAUsed` is only "Yes" for IAM or root users who used MFA, so the check treats a missing value as "unknown", not "no".

## Score

Weights: INFO 0, LOW 1, MEDIUM 5, HIGH 15, CRITICAL 40, capped at 100. These numbers are a choice, not a standard. The score is for comparing two runs of the same account (did it improve after the fixes?), not different accounts. The five highest-scoring resources are listed so you know where to start. `--min-severity` hides low findings from the list but the score and exit code still use all of them.

## Untrusted data

Bucket names, user names, policy names and CloudTrail fields are chosen by whoever created them (CloudTrail's `userAgent`, for example, is whatever the caller sent). In the HTML report every value goes through `html.escape()`, and on the terminal control characters are shown as `\x1b`-style text, so an ANSI sequence in a log field cannot clear the screen or hide lines. Tests put `<script>` and ANSI sequences in findings and check they come out neutralised.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No HIGH or CRITICAL findings |
| 1 | At least one HIGH or CRITICAL finding |
| 2 | Could not connect, or a usage error (including: none of the CloudTrail files could be read) |
| 3 | No HIGH or CRITICAL findings, but some checks could not be completed: the result is incomplete |
