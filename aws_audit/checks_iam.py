"""
checks_iam.py - Regole per utenti IAM, access key, account root e policy. Nessuna chiamata ad AWS.

Riceve le righe del credential report e i documenti JSON delle policy, e restituisce Finding.
"""

import csv
import io
import json
from datetime import datetime, timezone
from urllib.parse import unquote

from .findings import Finding, SEVERITIES, SEVERITY_RANK

DEFAULT_MAX_KEY_AGE = 90
DEFAULT_MAX_INACTIVE = 90
NEVER_USED_KEY_GRACE_DAYS = 30
ROOT_RECENT_USE_DAYS = 30
ROOT_USER = "<root_account>"


# ---------------------------------------------------------------------------
# Credential report
# ---------------------------------------------------------------------------

def parse_credential_report(csv_text):
    return list(csv.DictReader(io.StringIO(csv_text)))


def is_true(value):
    return str(value).strip().lower() == "true"


def parse_time(value):
    if not value or value in ("N/A", "no_information", "not_supported"):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _days_since(now, then):
    return (now - then).days


def check_credential_row(row, now, max_key_age=DEFAULT_MAX_KEY_AGE, max_inactive=DEFAULT_MAX_INACTIVE):
    """Analizza la riga di un utente (o dell'account root). `now` arriva da fuori per test ripetibili."""
    user = row.get("user", "?")
    if user == ROOT_USER:
        return _check_root(row, now)

    findings = []
    has_password = is_true(row.get("password_enabled"))
    if has_password and not is_true(row.get("mfa_active")):
        findings.append(Finding(
            "iam", user, "HIGH", "Console user without MFA",
            "The user can sign in to the console with a password but has no MFA device.", "global",
            "Require MFA for every user who can use the console.", "password enabled, no MFA"))
    if has_password:
        findings += _check_password_use(row, user, now, max_inactive)
    for number in (1, 2):
        findings += _check_access_key(row, user, number, now, max_key_age, max_inactive)
    return findings


def _check_password_use(row, user, now, max_inactive):
    last_used = row.get("password_last_used")
    if last_used == "N/A":
        created = parse_time(row.get("user_creation_time"))
        if created and _days_since(now, created) > max_inactive:
            return [Finding("iam", user, "LOW", "Console password never used",
                            f"The user was created {_days_since(now, created)} days ago and never signed in.",
                            "global", "Remove the console password if the user does not need console access.",
                            "password never used")]
        return []
    used = parse_time(last_used)
    if used and _days_since(now, used) > max_inactive:
        return [Finding("iam", user, "LOW", "Console password not used recently",
                        f"Last sign-in was {_days_since(now, used)} days ago.", "global",
                        "Review whether this user still needs console access.", f"last sign-in {_days_since(now, used)}d ago")]
    return []


def _check_access_key(row, user, number, now, max_key_age, max_inactive):
    if not is_true(row.get(f"access_key_{number}_active")):
        return []
    findings = []
    rotated = parse_time(row.get(f"access_key_{number}_last_rotated"))
    last_used = parse_time(row.get(f"access_key_{number}_last_used_date"))
    age = _days_since(now, rotated) if rotated else None

    if age is not None and age > max_key_age:
        findings.append(Finding("iam", user, "MEDIUM", f"Access key {number} older than {max_key_age} days",
                                f"Created or last rotated {age} days ago.", "global",
                                "Rotate access keys regularly, or switch to short-lived roles.", f"key age {age}d"))
    if last_used is None:
        if age is not None and age > NEVER_USED_KEY_GRACE_DAYS:
            findings.append(Finding("iam", user, "LOW", f"Access key {number} active but never used",
                                    f"The key is {age} days old and has no recorded use. Delete it if unused.",
                                    "global", "Delete access keys that are not used.", f"never used, {age}d old"))
    else:
        idle = _days_since(now, last_used)
        if idle > max_inactive:
            findings.append(Finding("iam", user, "MEDIUM", f"Access key {number} not used recently",
                                    f"Last used {idle} days ago. Disable or delete it if no longer needed.",
                                    "global", "Disable or delete unused access keys.", f"idle {idle}d"))
    return findings


def _check_root(row, now):
    findings = []
    resource = "root account"
    if not is_true(row.get("mfa_active")):
        findings.append(Finding("iam", resource, "CRITICAL", "Root account has no MFA",
                                "The root user has no MFA device.", "global",
                                "Enable MFA on the root account and store the device safely.", "root without MFA"))
    active_keys = [n for n in (1, 2) if is_true(row.get(f"access_key_{n}_active"))]
    if active_keys:
        findings.append(Finding("iam", resource, "CRITICAL", "Root account has active access keys",
                                f"{len(active_keys)} active access key(s) on the root user.", "global",
                                "Delete root access keys and use IAM users or roles instead.",
                                f"{len(active_keys)} active key(s)"))
    used_dates = [parse_time(row.get("password_last_used"))]
    used_dates += [parse_time(row.get(f"access_key_{n}_last_used_date")) for n in (1, 2)]
    used_dates = [d for d in used_dates if d]
    if used_dates:
        days = _days_since(now, max(used_dates))
        if days <= ROOT_RECENT_USE_DAYS:
            findings.append(Finding("iam", resource, "MEDIUM", "Root account used recently",
                                    f"The root user was last used {days} day(s) ago.", "global",
                                    "Avoid using root for daily work; use it only for the few tasks that require it.",
                                    f"root used {days}d ago"))
    return findings


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _lower_severity(severity):
    return SEVERITIES[max(SEVERITY_RANK[severity] - 1, 0)]


def _load_document(document):
    if isinstance(document, dict):
        return document
    if isinstance(document, str):
        try:
            return json.loads(unquote(document))
        except ValueError:
            return {}
    return {}


def check_policy_document(policy_name, document, attachment_count=1):
    """Cerca permessi troppo ampi ('*') in una policy gestita dal cliente. Le Condition non sono valutate."""
    doc = _load_document(document)
    findings = []
    resource = f"policy/{policy_name}"

    for index, statement in enumerate(_as_list(doc.get("Statement")), start=1):
        if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
            continue
        if "*" not in _as_list(statement.get("Resource")):
            continue
        actions = [a for a in _as_list(statement.get("Action")) if isinstance(a, str)]
        wildcards = sorted(a for a in actions if a == "*" or a.endswith(":*"))
        if not wildcards:
            continue

        if "*" in wildcards:
            severity, title = "CRITICAL", "Policy allows all actions on all resources"
        elif any(a.lower() == "iam:*" for a in wildcards):
            severity, title = "HIGH", "Policy allows all IAM actions on all resources"
        else:
            severity, title = "MEDIUM", "Policy allows all actions of a service on all resources"

        detail = f"Statement {index}: Allow {', '.join(wildcards)} on Resource \"*\"."
        if "Condition" in statement:
            detail += " The statement has a Condition, which this tool does not evaluate."
        if attachment_count == 0:
            severity = _lower_severity(severity)
            detail += " The policy is not attached to anything, so the severity is one level lower."
        findings.append(Finding("iam", resource, severity, title, detail, "global",
                                "Grant only the actions and resources that are actually needed.",
                                ", ".join(wildcards)))
    return findings
