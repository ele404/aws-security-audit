# Minimal IAM permissions

The live checks (`s3`, `ec2`, `iam`, `all`) only read. This policy covers every call:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "s3:ListAllMyBuckets",
        "s3:GetBucketAcl",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetAccountPublicAccessBlock",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeRegions",
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
        "iam:ListPolicies",
        "iam:GetPolicyVersion"
      ],
      "Resource": "*"
    }
  ]
}
```

Notes:

- `sts:GetCallerIdentity` needs no permission in practice, but listing it does no harm.
- `s3:GetAccountPublicAccessBlock` is the account-level Block Public Access check (served by the `s3control` endpoint).
- `ec2:DescribeRegions` is only needed with `--all-regions`.
- The AWS managed policies `SecurityAudit` or `ReadOnlyAccess` also cover everything here, if you prefer a ready-made one.
- Missing a permission is not fatal: the tool reports `AccessDenied` for that check, warns that the score may be too low, carries on, and exits with code 3 (if nothing HIGH or CRITICAL was found) so a script can tell an incomplete run from a clean one.
- This list was checked against a recording of every API call the tool makes, run against an emulator: twelve operations, twelve permissions.
- `"Resource": "*"` is on purpose. An IAM linter (parliament) flags it as low severity for `s3:GetBucketAcl`, `s3:GetBucketPolicyStatus`, `s3:GetBucketPublicAccessBlock` and `iam:GetPolicyVersion`, because those actions could be limited to named buckets or policies. An audit has to read every bucket and every policy in the account, including ones created after the policy was written, so the wildcard stays. The policy only allows reads.

The `cloudtrail` command reads local files and needs no AWS permissions at all.

## Setting up a profile

```
aws configure --profile audit
python3 -m aws_audit all --profile audit --region eu-west-1
```

Access keys live in `~/.aws/credentials`, outside the repository. Never copy them into the project folder.
