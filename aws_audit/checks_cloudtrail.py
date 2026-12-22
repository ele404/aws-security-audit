"""
checks_cloudtrail.py - Analisi OFFLINE dei log di CloudTrail. Nessuna chiamata ad AWS.

Legge i file di log (JSON con un array "Records", o JSON Lines con un evento per riga,
anche dentro file .gz) e segnala eventi degni di nota:
  * uso dell'account root
  * accessi alla console senza MFA o falliti
  * creazione di access key
  * modifiche a policy IAM, bucket policy e security group
  * disattivazione del logging di CloudTrail
  * assegnazione di policy di amministratore

I nomi dei campi seguono la documentazione CloudTrail (eventSource, eventName,
userIdentity, responseElements.ConsoleLogin, additionalEventData.MFAUsed).
L'analisi di log vecchi non e' un controllo in tempo reale: serve a trovare
tracce dopo i fatti, o a esercitarsi con dati di esempio.
"""

import gzip
import json
from .findings import Finding

# Eventi che creano o cambiano permessi in modo sensibile.
IAM_WRITE_EVENTS = {
    "CreateUser", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile",
    "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
    "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy",
    "CreatePolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion",
    "CreateRole", "UpdateAssumeRolePolicy", "AddUserToGroup",
}
ADMIN_ATTACH_EVENTS = {"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"}
NETWORK_EVENTS = {
    "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress",
    "RevokeSecurityGroupIngress", "CreateSecurityGroup",
}
S3_POLICY_EVENTS = {"PutBucketPolicy", "PutBucketAcl", "DeleteBucketPolicy", "PutBucketPublicAccessBlock"}
# Eventi che spengono o indeboliscono il logging stesso.
LOGGING_EVENTS = {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"}

ADMIN_POLICY_ARNS = {
    "arn:aws:iam::aws:policy/AdministratorAccess",
    "arn:aws:iam::aws:policy/IAMFullAccess",
    "arn:aws:iam::aws:policy/PowerUserAccess",
}


# ---------------------------------------------------------------------------
# Lettura dei file
# ---------------------------------------------------------------------------

def _open(path):
    """Apre un file di log, trasparente ai .gz."""
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, encoding="utf-8")


def read_events(path):
    """
    Legge gli eventi da un file. Accetta due formati:
      * un oggetto JSON con un array "Records" (il formato dei file S3 di CloudTrail)
      * JSON Lines: un evento JSON per riga (il formato di CloudTrail Lake e di molti export)
    Restituisce (eventi, errore_o_None). Un file illeggibile non deve far saltare gli altri.
    """
    try:
        with _open(path) as handle:
            text = handle.read()
    except OSError as exc:
        return [], f"cannot read {path}: {exc}"

    no_events = f"{path}: no CloudTrail events (expected a Records array or one event per line)"
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            data = json.loads(text)
        except ValueError as exc:
            if '"Records"' in stripped[:200]:
                return [], f"{path}: invalid JSON ({exc})"
            data = None                       # forse JSON Lines: un oggetto per riga
        if isinstance(data, dict):
            if "Records" in data:
                records = data["Records"]
                if not isinstance(records, list):
                    return [], f"{path}: Records is not a list"
                return [r for r in records if isinstance(r, dict)], None
            if "eventName" in data:           # un singolo evento
                return [data], None
            # Un JSON valido ma che non e' CloudTrail: meglio dirlo che dare "Clean".
            return [], no_events

    events, errors = [], 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            errors += 1
            continue
        if isinstance(item, dict) and "eventName" in item:
            events.append(item)
        else:
            errors += 1
    if not events:
        return [], (f"{path}: not valid CloudTrail JSON" if errors else no_events)
    return events, (f"{path}: skipped {errors} malformed line(s)" if errors else None)


# ---------------------------------------------------------------------------
# Lettura di un singolo evento
# ---------------------------------------------------------------------------

def actor(event):
    """Chi ha fatto l'azione, in forma leggibile."""
    identity = event.get("userIdentity", {})
    if identity.get("type") == "Root":
        return "root"
    return identity.get("arn") or identity.get("userName") or identity.get("type") or "unknown"


def event_summary(event):
    """Campi che mettiamo nell'evidenza di un Finding."""
    return (f"{event.get('eventTime', '?')} {event.get('eventName', '?')} "
            f"by {actor(event)} from {event.get('sourceIPAddress', '?')}")


def is_console_login(event):
    return (event.get("eventSource") == "signin.amazonaws.com"
            and event.get("eventName") == "ConsoleLogin")


def login_result(event):
    """'Success' o 'Failure' per un ConsoleLogin, altrimenti ''."""
    return event.get("responseElements", {}).get("ConsoleLogin", "")


def mfa_used(event):
    """True/False/None (None = non indicato) per un ConsoleLogin."""
    value = event.get("additionalEventData", {}).get("MFAUsed")
    if value is None:
        return None
    return value == "Yes"


# ---------------------------------------------------------------------------
# Analisi
# ---------------------------------------------------------------------------

def analyze_events(events):
    """
    Scorre gli eventi e restituisce (findings, statistiche).

    I findings per lo piu' raggruppano eventi simili (una riga "N accessi senza MFA"),
    cosi' un file grande non produce migliaia di righe.
    """
    stats = {"events": 0, "root_events": 0, "failed_logins": 0, "logins_without_mfa": 0}
    root_events, failed_logins, no_mfa_logins = [], [], []
    key_creations, admin_grants, logging_changes = [], [], []
    policy_changes, network_changes, s3_changes = [], [], []

    for event in events:
        if not isinstance(event, dict):
            continue
        stats["events"] += 1
        name = event.get("eventName", "")
        identity = event.get("userIdentity", {})

        if identity.get("type") == "Root":
            stats["root_events"] += 1
            root_events.append(event)

        if is_console_login(event):
            result = login_result(event)
            if result == "Failure":
                stats["failed_logins"] += 1
                failed_logins.append(event)
            elif result == "Success" and mfa_used(event) is False:
                stats["logins_without_mfa"] += 1
                no_mfa_logins.append(event)

        if name == "CreateAccessKey":
            key_creations.append(event)
        if name in ADMIN_ATTACH_EVENTS:
            arn = event.get("requestParameters", {}).get("policyArn", "")
            if arn in ADMIN_POLICY_ARNS:
                admin_grants.append(event)
        if name in LOGGING_EVENTS:
            logging_changes.append(event)
        if name in IAM_WRITE_EVENTS:
            policy_changes.append(event)
        if name in NETWORK_EVENTS:
            network_changes.append(event)
        if name in S3_POLICY_EVENTS:
            s3_changes.append(event)

    findings = []
    findings += _group(root_events, "cloudtrail", "Root account activity", "HIGH",
                       "The root account was used. It should be used only for the few tasks that require it.",
                       "Avoid root for daily work; set up IAM users or roles and an alarm on root usage.")
    findings += _group(failed_logins, "cloudtrail", "Failed console sign-ins", "MEDIUM",
                       "Failed console sign-in attempts were recorded, which may be password guessing.",
                       "Review the source IPs and the targeted accounts; enforce MFA and strong passwords.")
    findings += _group(no_mfa_logins, "cloudtrail", "Console sign-in without MFA", "MEDIUM",
                       "Successful console sign-ins happened without MFA.",
                       "Require MFA for every user who can use the console.")
    findings += _group(logging_changes, "cloudtrail", "CloudTrail logging changed", "HIGH",
                       "Events that stop or change CloudTrail logging were recorded. This is often done to hide activity.",
                       "Confirm each change was expected; protect the trail and alarm on these events.")
    findings += _group(admin_grants, "cloudtrail", "Administrator policy attached", "HIGH",
                       "An AWS administrator-level policy was attached to a user, group or role.",
                       "Confirm the grant was intended and follow least privilege.")
    findings += _group(key_creations, "cloudtrail", "Access keys created", "LOW",
                       "New access keys were created. Long-lived keys are a common source of leaks.",
                       "Prefer short-lived roles; track and rotate any keys that are created.")
    findings += _group(policy_changes, "cloudtrail", "IAM permissions changed", "LOW",
                       "IAM users, roles or policies were created or changed.",
                       "Review the changes against what was expected.")
    findings += _group(network_changes, "cloudtrail", "Security group rules changed", "LOW",
                       "Security group rules were changed. Check whether anything was opened to the internet.",
                       "Review the new rules; combine with the EC2 check in this tool.")
    findings += _group(s3_changes, "cloudtrail", "S3 bucket policy or ACL changed", "LOW",
                       "A bucket policy, ACL or public access block was changed.",
                       "Confirm the bucket did not become public; combine with the S3 check in this tool.")
    return findings, stats


def _group(events, service, title, severity, detail, remediation):
    """Un Finding per un gruppo di eventi simili, con l'evidenza dei primi."""
    if not events:
        return []
    examples = "; ".join(event_summary(e) for e in events[:3])
    actors = sorted({actor(e) for e in events})
    return [Finding(service, title.lower().replace(" ", "-"), severity, title,
                    f"{detail} ({len(events)} event(s), actors: {', '.join(actors[:5])}).",
                    "global", remediation, examples[:480])]
