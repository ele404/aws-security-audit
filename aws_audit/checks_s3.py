"""
checks_s3.py - Regole per i bucket S3. Nessuna chiamata ad AWS.

Riceve ACL, stato della policy e configurazione Block Public Access, e restituisce Finding.
"""

from .findings import Finding

PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "Everyone (anonymous)",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "Any AWS account",
}
PUBLIC_ACCESS_BLOCK_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def check_bucket_acl(bucket, acl):
    """Permessi concessi a tutti o a qualsiasi utente AWS nella ACL del bucket."""
    findings = []
    for grant in acl.get("Grants", []):
        uri = grant.get("Grantee", {}).get("URI")
        if uri not in PUBLIC_GROUPS:
            continue
        permission = grant.get("Permission", "?")
        can_write = permission in ("WRITE", "WRITE_ACP", "FULL_CONTROL")
        severity = "CRITICAL" if can_write else "HIGH"
        findings.append(Finding(
            "s3", bucket, severity, "Bucket ACL grants public access",
            f"{PUBLIC_GROUPS[uri]} has {permission} on the bucket ACL.", "global",
            "Remove the public grant and turn on Block Public Access.",
            f"{PUBLIC_GROUPS[uri]}: {permission}"))
    return findings


def check_bucket_policy_status(bucket, is_public):
    """AWS calcola se la bucket policy rende il bucket pubblico: ci fidiamo di quel valore."""
    if not is_public:
        return []
    return [Finding(
        "s3", bucket, "HIGH", "Bucket policy makes the bucket public",
        "AWS evaluates the bucket policy as public (IsPublic = true).", "global",
        "Review the bucket policy and remove the public statements, or turn on Block Public Access.",
        "IsPublic = true")]


def check_public_access_block(bucket, config):
    """Controlla i quattro interruttori di Block Public Access a livello di bucket."""
    if config is None:
        return [Finding(
            "s3", bucket, "MEDIUM", "No public access block configured",
            "The bucket has no Block Public Access settings (account-level settings are checked separately).",
            "global", "Turn on all four Block Public Access settings unless the bucket must be public.",
            "no PublicAccessBlock")]
    missing = [flag for flag in PUBLIC_ACCESS_BLOCK_FLAGS if not config.get(flag, False)]
    if not missing:
        return []
    # "Spento del tutto" e "acceso solo in parte" sono situazioni diverse: il titolo lo dice.
    title = ("Public access block turned off" if len(missing) == len(PUBLIC_ACCESS_BLOCK_FLAGS)
             else "Public access block only partly enabled")
    return [Finding(
        "s3", bucket, "MEDIUM", title,
        f"Not enabled: {', '.join(missing)}.", "global",
        "Enable all four Block Public Access settings.", ", ".join(missing))]


def check_account_public_access_block(config):
    """Block Public Access a livello di ACCOUNT: vale per tutti i bucket."""
    if config is None:
        return [Finding(
            "s3", "account", "MEDIUM", "No account-level Block Public Access",
            "The account has no account-wide Block Public Access, so it depends on each bucket's own settings.",
            "global", "Turn on account-level Block Public Access in the S3 settings.", "no account PublicAccessBlock")]
    missing = [flag for flag in PUBLIC_ACCESS_BLOCK_FLAGS if not config.get(flag, False)]
    if not missing:
        return []
    if len(missing) == len(PUBLIC_ACCESS_BLOCK_FLAGS):      # configurato ma tutto spento = assente
        return check_account_public_access_block(None)
    return [Finding(
        "s3", "account", "LOW", "Account-level Block Public Access only partly enabled",
        f"Not enabled at account level: {', '.join(missing)}.", "global",
        "Enable all four settings at account level for defence in depth.", ", ".join(missing))]
